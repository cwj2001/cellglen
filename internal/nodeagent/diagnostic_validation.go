package nodeagent

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
)

func diagnosticOperationKind(kind string) bool {
	switch kind {
	case "create", "restore", "capture", "refresh", "lifetimeSet", "remove", "removeSnapshot", "checkpointRestore", "publish", "pause", "resume", "hibernate", "remoteHibernate":
		return true
	}
	return false
}

func diagnosticOperationCode(code string) bool {
	switch code {
	case "", "execution_failed", "sandbox_oom_killed", "sandbox_failed", templateBuildFailed, "storage_busy", "operation_pending", "request_cancelled", "operation_conflict", "instance_cancelled", "snapshot_cancelled", "not_found", "expired", "node_draining", "node_capacity", "snapshot_capacity", "checkpoint_unavailable", "checkpoint_invalid", "checkpoint_store_unavailable":
		return true
	}
	return false
}

func diagnosticObservationCode(code string) bool {
	switch code {
	case "diagnostics_unavailable", "diagnostics_corrupt", "resource_missing", "resource_unavailable", "resource_stale", "memory_limit_shrank", "disk_limit_shrank", "ledger_unavailable", "resource_closed", "request_cancelled", "sandbox_stale":
		return true
	}
	return false
}

func diagnosticOwner(owner core.ExecutionOwner) bool {
	return identifier.MatchString(owner.NodeID) && identifier.MatchString(owner.Incarnation) && owner.Generation != 0
}

func diagnosticAvailability(availability, code string) bool {
	switch availability {
	case "available":
		return code == ""
	case "partial", "unavailable":
		return diagnosticObservationCode(code)
	}
	return false
}

// ValidateDiagnosticResult is the canonical consumer check for query shape,
// bounds and safe projection vocabulary. It does not establish execution
// ownership: callers must additionally compare Node.Owner to their existing fence.
// Availability/readiness is the node's lifecycle observation; ExpiresAt remains
// a wall projection and is not an independent downstream expiry authority.
func ValidateDiagnosticResult(q diagnostics.Query, n diagnostics.Node) bool {
	if !validDiagnosticQuery(q) || n.Version != diagnostics.Version || n.ObservedAt.IsZero() || !diagnosticOwner(n.Owner) || !diagnosticAvailability(n.Availability, n.ReasonCode) || n.Operations == nil || len(n.NextCursor) > diagnostics.MaxCursorBytes || !utf8.ValidString(n.NextCursor) || strings.ContainsAny(n.NextCursor, "\r\n\x00") {
		return false
	}
	if (q.Kind == "logs") != (n.Logs != nil) {
		return false
	}
	if !validEgressAdmissionReason(n.AdmissionReasonCode) || q.Kind != "summary" && n.AdmissionReasonCode != "" {
		return false
	}
	if n.VolumeRenewal != nil && ((q.Kind != "summary" && q.Kind != "sandbox") || !validVolumeRenewalObservation(*n.VolumeRenewal)) {
		return false
	}
	if !n.Truncated && n.NextCursor != "" || n.NextCursor != "" && len(n.Operations)+len(n.Backlog) == 0 || n.Truncated && n.Availability == "available" && n.NextCursor == "" || q.Kind != "backlog" && len(n.Backlog) != 0 {
		return false
	}
	limit := q.Limit
	if limit == 0 {
		limit = diagnostics.DefaultLimit
	}
	switch q.Kind {
	case "summary":
		if n.Sandbox != nil || len(n.Operations) != 0 || n.Truncated || n.NextCursor != "" || n.Capacity == nil && n.Availability == "available" {
			return false
		}
	case "operation":
		if n.Capacity != nil || n.Sandbox != nil || n.Truncated || n.NextCursor != "" || len(n.Operations) != 1 || n.Operations[0].Key != q.Key {
			return false
		}
	case "operations":
		if n.Capacity != nil || n.Sandbox != nil || len(n.Operations) > limit {
			return false
		}
	case "backlog":
		if n.Capacity != nil || n.Sandbox != nil || len(n.Operations) != 0 || n.Backlog == nil || len(n.Backlog) > limit {
			return false
		}
	case "sandbox", "logs":
		if n.Capacity != nil || n.Sandbox == nil || len(n.Operations) > limit || n.Sandbox.ID != q.SandboxID || n.Sandbox.Owner != n.Owner || (n.Sandbox.TemplateID != "" && !core.ValidStaticTemplateID(n.Sandbox.TemplateID)) {
			return false
		}
		if q.Kind == "logs" && (n.Truncated || len(n.Operations) != 0 || n.Logs.State != n.Sandbox.State || !n.Logs.Valid(q)) {
			return false
		}
		phase, state := diagnosticBindingPhase(n.Sandbox.Phase)
		if phase != n.Sandbox.Phase || state != n.Sandbox.State {
			return false
		}
		if phase == "ready" && (n.Sandbox.CreatedAt.IsZero() || n.Sandbox.ExpiresAt.IsZero()) && n.Availability == "available" {
			return false
		}
	}
	if n.Capacity != nil && !validDiagnosticCapacity(*n.Capacity, n) {
		return false
	}
	start, ok := diagnosticResultCursor(q.Cursor, q, n.Owner)
	if !ok || !validDiagnosticBacklog(n, start) {
		return false
	}
	last := string(start.Last)
	for _, op := range n.Operations {
		if !validDiagnosticKey(op.Key) || op.Key <= last || (op.SandboxID != "" && !identifier.MatchString(op.SandboxID)) || (q.SandboxID != "" && op.SandboxID != q.SandboxID) || !diagnosticOperationCode(op.ReasonCode) || (op.Stage != "" && safeStartupStage(op.Stage) != op.Stage) {
			return false
		}
		last = op.Key
		kind, _, _ := strings.Cut(op.Key, ":")
		if op.Kind == "unknown" {
			if n.Availability == "available" || op.State != "unknown" {
				return false
			}
		} else if !diagnosticOperationKind(op.Kind) || op.Kind != kind {
			return false
		}
		switch op.Phase {
		case "queued", "pending":
			if op.State != "unknown" {
				return false
			}
		case "done":
		case "unknown":
			if n.Availability == "available" || op.State != "unknown" {
				return false
			}
		default:
			return false
		}
		switch op.State {
		case "succeeded":
			if op.Phase != "done" || op.ReasonCode != "" {
				return false
			}
		case "failed":
			if op.Phase != "done" || op.ReasonCode == "" || op.ReasonCode == "operation_pending" {
				return false
			}
		case "unknown":
		default:
			return false
		}
	}
	if n.NextCursor != "" {
		next, valid := diagnosticResultCursor(n.NextCursor, q, n.Owner)
		if !valid || n.NextCursor == q.Cursor {
			return false
		}
		if q.Kind == "backlog" {
			lastItem := n.Backlog[len(n.Backlog)-1]
			if next.Source != lastItem.Source || string(next.Last) != lastItem.Key {
				return false
			}
		} else if string(next.Last) != last {
			return false
		}
	}
	b, err := json.Marshal(n)
	return err == nil && len(b) <= diagnostics.MaxResponseBytes
}

func validDiagnosticCapacity(c diagnostics.Capacity, n diagnostics.Node) bool {
	if c.ObservedAt.IsZero() || c.TrackedResidents == nil || *c.TrackedResidents < 0 || (c.MemoryPolicy != "guaranteed" && c.MemoryPolicy != "measured-headroom") || c.MemoryPoolBytes < 0 || c.CommittedMemoryBytes < 0 || c.PendingMemoryBytes < 0 || c.AvailableMemoryBytes < 0 || c.ClaimedCPUMilli < 0 || c.AvailableCPUMilli < 0 || c.CapacityCPUMilli < 0 || c.Waiting < 0 || (len(c.Unsupported) != 4 && len(c.Unsupported) != 5) {
		return false
	}
	seen := uint8(0)
	for _, bound := range c.Unsupported {
		var bit uint8
		switch bound {
		case "disk":
			bit = 1
		case "io":
			bit = 2
		case "processes":
			bit = 4
		case "file_descriptors":
			bit = 8
		case "network":
			bit = 16
		default:
			return false
		}
		if seen&bit != 0 {
			return false
		}
		seen |= bit
	}
	diskSupported := seen&1 == 0
	if diskSupported {
		if seen != 30 || c.Disk == nil {
			return false
		}
		d := c.Disk
		if d.PoolBytes <= 0 || d.CommittedBytes < 0 || d.PendingBytes < 0 || d.PendingBytes > d.CommittedBytes || d.AvailableBytes < 0 ||
			d.HeadroomBytes <= 0 || d.RecoveryReserveBytes <= 0 ||
			d.InodePool <= 0 || d.CommittedInodes < 0 || d.PendingInodes < 0 || d.PendingInodes > d.CommittedInodes || d.AvailableInodes < 0 ||
			d.HeadroomInodes <= 0 || d.RecoveryReserveInodes <= 0 ||
			d.MaxSandboxDiskBytes <= 0 || d.MaxSandboxDiskBytes > d.PoolBytes || d.MaxSandboxInodes <= 0 || d.PerSandboxHostInodes <= 0 || d.PerSandboxHostInodes > d.InodePool ||
			d.CacheBudgetBytes <= 0 || d.CacheCommittedBytes < 0 || d.CacheAvailableBytes < 0 ||
			d.CacheBudgetInodes <= 0 || d.CacheCommittedInodes < 0 || d.CacheAvailableInodes < 0 {
			return false
		}
	} else if seen != 31 || c.Disk != nil {
		return false
	}
	switch c.Availability {
	case "available":
		return c.ReasonCode == "" && !c.Stale && n.Availability == "available"
	case "partial":
		return n.Availability != "available" && n.ReasonCode == c.ReasonCode && (c.ReasonCode == "resource_stale" && c.Stale || (c.ReasonCode == "memory_limit_shrank" || c.ReasonCode == "disk_limit_shrank") && !c.Stale)
	}
	return false
}

// Consumers can validate cursor structure and query binding, not the node's
// private signature. Authentication of supplied cursors remains producer-owned.
func diagnosticResultCursor(encoded string, q diagnostics.Query, owner core.ExecutionOwner) (diagnosticCursor, bool) {
	var c diagnosticCursor
	if encoded == "" {
		return c, true
	}
	body, signature, ok := strings.Cut(encoded, ".")
	if !ok {
		return c, false
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(body)
	if err != nil {
		return c, false
	}
	mac, err := base64.RawURLEncoding.Strict().DecodeString(signature)
	if err != nil || len(mac) != 32 || json.Unmarshal(payload, &c) != nil {
		return c, false
	}
	canonical, err := json.Marshal(c)
	if err != nil || !bytes.Equal(canonical, payload) || c.Version != diagnostics.Version || c.Kind != q.Kind || c.Sandbox != q.SandboxID || c.Owner != owner || !validDiagnosticKey(string(c.Last)) {
		return c, false
	}
	if q.Kind == "backlog" {
		return c, diagnosticBacklogSource(c.Source) >= 0
	}
	return c, c.Source == ""
}

func validDiagnosticBacklog(n diagnostics.Node, start diagnosticCursor) bool {
	lastSource, lastKey := -1, ""
	if start.Source != "" {
		lastSource, lastKey = diagnosticBacklogSource(start.Source), string(start.Last)
	}
	for _, item := range n.Backlog {
		source := diagnosticBacklogSource(item.Source)
		if source < 0 || source < lastSource || source == lastSource && item.Key <= lastKey || !validDiagnosticKey(item.Key) || (item.SubjectID != "" && !identifier.MatchString(item.SubjectID)) {
			return false
		}
		lastSource, lastKey = source, item.Key
		if item.Owner != nil && (!diagnosticOwner(*item.Owner) || item.Owner.NodeID != n.Owner.NodeID || item.Owner.Incarnation != n.Owner.Incarnation) {
			return false
		}
		if item.ReasonCode != "" && item.ReasonCode != "diagnostics_corrupt" && (item.Source != "operations" || !diagnosticOperationCode(item.ReasonCode)) || item.ReasonCode == "diagnostics_corrupt" && n.Availability == "available" {
			return false
		}
		if item.Kind == "unknown" && (n.Availability == "available" || item.State != "unknown") {
			return false
		}
		switch item.Source {
		case "operations":
			kind, _, _ := strings.Cut(item.Key, ":")
			if item.State != "unknown" || (item.Kind != "unknown" && (!diagnosticOperationKind(item.Kind) || kind != item.Kind)) || (item.Phase != "queued" && item.Phase != "pending" && (item.Phase != "unknown" || n.Availability == "available")) {
				return false
			}
		case "bindings":
			phase, state := diagnosticBindingPhase(item.Phase)
			if item.SubjectID != item.Key || !identifier.MatchString(item.Key) || phase != item.Phase || phase == "ready" || phase == "paused" || phase == "hibernated" || phase == "remote-hibernated" || phase == "removed" || phase == "cancelled" || (item.Owner == nil && item.ReasonCode != "diagnostics_corrupt") || (item.Kind != "unknown" && item.Kind != "instance" && item.Kind != "snapshot") || (item.Kind != "unknown" && item.State != state) {
				return false
			}
		case "cancellations":
			if item.SubjectID != item.Key || !identifier.MatchString(item.Key) || item.Phase != "queued" || (item.Kind != "unknown" && item.Kind != "instance" && item.Kind != "snapshot") || (item.Kind != "unknown" && item.State != "queued") {
				return false
			}
		}
	}
	return true
}
