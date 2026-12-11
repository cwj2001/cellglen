package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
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
	admissionReason := a.egressAdmissionFence
	activeInstances := a.instanceCount
	accepting := a.egressAdmissionFence == "" && activeInstances < policy.MaxInstances && len(a.freePorts) >= len(a.cfg.HTTPPorts)+1
	a.mu.Unlock()
	pool := ad.MemoryPoolBytes
	if pool < 0 {
		pool = 0
	}
	h := core.NodeHeartbeat{ID: a.cfg.ID, Incarnation: a.Incarnation(), TemplateID: a.cfg.TemplateID, CPUCount: p.CPUCount, MemoryMB: p.MemoryMB, DiskSizeMB: p.DiskSizeMB, Accepting: profileAccepting && !policy.Draining && accepting, CPUCapacityMilli: ad.CapacityCPU, MemoryPoolBytes: uint64(pool), ActiveInstances: activeInstances}
	info := NodeInfo{Owner: a.owner(1), Heartbeat: h, RouteTag: a.routeTag, PoolIdentity: a.resources.Identity(), NativeHomeIdentity: a.nativeHomeIdentity, PortMin: a.cfg.PortMin, PortMax: a.cfg.PortMax, MaxInstances: policy.MaxInstances, MaxSnapshots: policy.MaxSnapshots, PolicyVersion: policy.Version, Diagnostics: true}
	info.AdmissionReasonCode = admissionReason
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
	if prove {
		a.mu.Lock()
		defer a.mu.Unlock()
		retained, authorityErr := a.hasAuthorityResponsibility()
		if authorityErr != nil {
			return pending()
		}
		if retained || len(a.active) != 0 {
			return response{Info: &info}
		}
		retained, authorityErr = a.resources.HasResponsibility()
		if authorityErr != nil {
			return pending()
		}
		if !retained {
			currentHome, homeErr := homeIdentity(a.cfg.Worker.Home)
			if homeErr != nil || currentHome == "" || currentHome != a.nativeHomeIdentity {
				return pending()
			}

			ids, e := a.engine.RunningIDs(ctx)
			if e != nil {
				return pending()
			}
			if proof, ok := a.engine.(interface {
				SnapshotRefs(context.Context) ([]string, error)
			}); ok && len(ids) == 0 {
				refs, e := proof.SnapshotRefs(ctx)
				if e != nil {
					return pending()
				}
				info.Quiescent = len(refs) == 0
			}
		}
	}
	return response{Info: &info}
}
func (a *Agent) readLocked(q command) response {
	switch q.Operation {
	case "instance":
		i, p, e := a.journal.instance(q.ID)
		if errors.Is(e, sql.ErrNoRows) || p == "removed" || p == "cancelled" {
			return refused("not_found")
		}
		if e != nil {
			return pending()
		}

		now := a.wallTime()
		if !i.ExpiresAt.IsZero() && a.instanceExpiredAt(i, now) {
			return refused("expired")
		}
		if !stableSuspensionPhase(p) || a.egressIntegrityFencedLocked(i.ID) {
			i.State = "unknown"
			out := pending()
			d := a.descriptorInstanceAt(i, now)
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
		d := a.descriptorInstanceAt(i, now)
		return response{Instance: &d}
	case "snapshot":
		s, p, e := a.journal.snapshot(q.ID)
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
	if kind == "instance" {
		if a.journal.db.QueryRow("SELECT COUNT(*) FROM bindings b JOIN deadlines d ON b.id=d.id WHERE b.kind='instance' AND b.phase='ready' AND d.expires>?", now.UnixNano()).Scan(&out.Running) != nil {
			return pending()
		}
	}
	rows, e := a.journal.db.Query("SELECT id,payload,phase FROM bindings WHERE kind=? AND id>? AND phase!='runtime-backing' AND (phase IN ('ready','paused','hibernated','remote-hibernated') OR (kind='snapshot' AND phase NOT IN ('removed','cancelled') AND (EXISTS(SELECT 1 FROM checkpoint_imports WHERE checkpoint_imports.id=bindings.id) OR EXISTS(SELECT 1 FROM authority WHERE key GLOB 'suspension:*' AND json_extract(CAST(value AS TEXT),'$.snapshotID')=bindings.id)))) AND (kind='snapshot' OR id IN (SELECT id FROM deadlines WHERE expires>?) OR EXISTS(SELECT 1 FROM operations o WHERE o.sid=bindings.id AND o.key GLOB 'lifetimeSet:*')) ORDER BY id LIMIT ?", kind, req.Cursor, now.UnixNano(), req.Limit+1)
	if e != nil {
		return pending()
	}
	defer rows.Close()
	bytesUsed := 0
	count := 0
	var instanceBindings [][]byte
	var instancePhases []string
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
		if kind == "instance" {
			var dto instanceDTO
			if json.Unmarshal(raw, &dto) != nil {
				return pending()
			}
			if a.instanceExpiredAt(dto.core(), now) {
				continue
			}
			out.Instances = append(out.Instances, dto)
			instanceBindings = append(instanceBindings, raw)
			instancePhases = append(instancePhases, p)
		} else {
			var dto snapshotDTO
			if json.Unmarshal(raw, &dto) != nil {
				return pending()
			}
			dto.AccessToken = ""
			dto.State = p
			out.Snapshots = append(out.Snapshots, dto)
		}
	}
	if rows.Err() != nil {
		return pending()
	}
	rows.Close()
	for n, dto := range out.Instances {
		// Selection and byte accounting use the original binding. Retain its
		// unprojected state and raw bytes for proof under this same lock.
		current := dto
		phase := instancePhases[n]
		dto.State = "unknown"
		if phase == "ready" && !a.egressIntegrityFencedLocked(dto.ID) {
			dto.State = "running"
		}
		if (phase == "paused" || phase == "hibernated" || phase == "remote-hibernated") && !a.egressIntegrityFencedLocked(dto.ID) {
			dto.State = phase
		}
		dto = instanceWire(dto.core())
		if !dto.EnvdObservation.IsZero() && !a.applicableObservationFromBindingAt(dto, current, instanceBindings[n], phase, now) {
			dto.EnvdObservation = core.EnvdObservation{}
		}
		dto.EnvVars = nil
		dto.AccessToken = ""
		out.Instances[n] = dto
	}
	return out
}
func (a *Agent) policyLocked(p *NodePolicy) response {
	if p == nil || p.Version == 0 || p.MaxInstances < 1 || p.MaxSnapshots < 1 {
		return refused("invalid_policy")
	}
	if p.Version < a.policy.Version {
		return refused("policy_version_conflict")
	}
	if p.Version == a.policy.Version {
		if *p == a.policy {
			return response{}
		}
		return refused("policy_version_conflict")
	}
	raw, _ := json.Marshal(p)
	if _, err := a.journal.db.Exec("INSERT INTO authority VALUES('policy',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", raw); err != nil {
		return pending()
	}
	a.policy = *p
	a.cacheInfoEnvelope()
	return response{}
}
func (a *Agent) validInstanceMetadata(i core.Instance) bool {
	if !i.EnvdObservation.IsZero() && (!i.EnvdObservation.Valid() || i.EnvdObservation.Origin.SandboxID != i.ID) {
		return false
	}
	_, ok := a.selectedStorage(i.StorageMode, i.StorageBindingID)
	tpl, ready := a.templateInfo(i.TemplateID)
	return ok && identifier.MatchString(i.ID) && i.Owner.NodeID == a.cfg.ID && i.Owner.Incarnation == a.Incarnation() && i.Owner.Generation > 0 && ready && tpl.Ready && len(i.AccessToken) >= 32 && len(i.AccessToken) <= 512 && i.CPUCount == tpl.Profile.CPUCount && i.MemoryMB == tpl.Profile.MemoryMB && i.DiskSizeMB == tpl.Profile.DiskSizeMB
}
func (a *Agent) validInstance(i core.Instance) bool {
	return a.validInstanceMetadata(i) && a.validAllocatedPorts(i.Ports)
}
