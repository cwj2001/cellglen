package nodeagent

import (
	"context"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/sys/unix"
)

const (
	ErrorCodeNodeIncarnationFenced = "node_incarnation_fenced"
	AdmissionFenceNodeFenced       = "node_incarnation_fenced"
	AdmissionFenceBootVerify       = "boot_fence_verification_pending"
)

// HeartbeatFenceResponse is sent with HTTP 409 only for an explicitly fenced
// incarnation. Code and Message retain the ordinary conflict wire format.
type HeartbeatFenceResponse struct {
	Code              int    `json:"code"`
	ErrorCode         string `json:"error_code"`
	Message           string `json:"message"`
	NodeID            string `json:"nodeId"`
	FencedIncarnation string `json:"fencedIncarnation"`
}

const (
	NodeConditionMemoryPressure     = "MemoryPressure"
	NodeConditionDiskPressure       = "DiskPressure"
	NodeConditionKVMUnavailable     = "KVMUnavailable"
	NodeConditionHelperDegraded     = "HelperDegraded"
	NodeConditionStorageUnreachable = "StorageUnreachable"
	NodeConditionTemplateDegraded   = "TemplateDegraded"

	ConditionTrue    = "True"
	ConditionFalse   = "False"
	ConditionUnknown = "Unknown"
)

type NodeConditionReport struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason,omitempty"`
	Message            string    `json:"message,omitempty"`
	LastTransitionTime time.Time `json:"lastTransitionTime"`
}

type NodeConditionConfig struct {
	MemoryPressurePercent float64 `json:"memoryPressurePercent,omitempty"`
	DiskPressurePercent   float64 `json:"diskPressurePercent,omitempty"`
	KVMDevicePath         string  `json:"kvmDevicePath,omitempty"`
	CheckHelperBinary     bool    `json:"checkHelperBinary,omitempty"`
}

type HeartbeatPayload struct {
	core.NodeHeartbeat
	Conditions   []NodeConditionReport     `json:"conditions,omitempty"`
	StreamPolicy *controlstreams.PolicyACK `json:"streamPolicy,omitempty"`
}

// Report template degradation through negotiated Info. Older controllers
// strictly validate the finite set of condition names in pushed heartbeats.
func heartbeatWireConditions(conditions []NodeConditionReport) []NodeConditionReport {
	for i, condition := range conditions {
		if condition.Type == NodeConditionTemplateDegraded {
			out := make([]NodeConditionReport, 0, len(conditions)-1)
			out = append(out, conditions[:i]...)
			return append(out, conditions[i+1:]...)
		}
	}
	return conditions
}

// InitHardware publishes the startup hardware fingerprint for Info and
// heartbeats. Call it once after New and before Run.
func (a *Agent) InitHardware() {
	hardware := CaptureHardwareFingerprint(a.cfg.StateDir)
	a.mu.Lock()
	defer a.mu.Unlock()
	snapshot := *a.infoEnvelope.current.Load()
	info := *snapshot.info
	info.Heartbeat.Hardware = &hardware
	snapshot.info = &info
	a.infoEnvelope.current.Store(&snapshot)
}

var nodeConditionTypes = [...]string{NodeConditionKVMUnavailable, NodeConditionStorageUnreachable, NodeConditionMemoryPressure, NodeConditionDiskPressure, NodeConditionHelperDegraded, NodeConditionTemplateDegraded}
var nodeConditionReason = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)

// Keep the wire grammar in sync with server.ValidateNodeConditions.
func validNodeConditions(conditions []NodeConditionReport) bool {
	var seen [len(nodeConditionTypes)]bool
	if len(conditions) > len(seen) {
		return false
	}
	for _, c := range conditions {
		i := slices.Index(nodeConditionTypes[:], c.Type)
		if i < 0 || seen[i] || c.Status != ConditionTrue && c.Status != ConditionFalse && c.Status != ConditionUnknown {
			return false
		}
		if len(c.Reason) > 128 || c.Reason != "" && !nodeConditionReason.MatchString(c.Reason) {
			return false
		}
		if len(c.Message) > 1024 || !utf8.ValidString(c.Message) || strings.IndexFunc(c.Message, unicode.IsControl) >= 0 {
			return false
		}
		seen[i] = true
	}
	return true
}

func (a *Agent) SetConditionProbes(kvmProbe, helperProbe func() error) {
	a.conditionMu.Lock()
	a.kvmProbe, a.helperProbe = kvmProbe, helperProbe
	a.conditionMu.Unlock()
}

func (a *Agent) observeNodeConditions(ctx context.Context, c diagnostics.Capacity, admissionReason string) []NodeConditionReport {
	a.conditionMu.Lock()
	kvmProbe, helperProbe := a.kvmProbe, a.helperProbe
	a.conditionMu.Unlock()

	_, isFC := a.engine.(*worker.Firecracker)
	var cfg NodeConditionConfig
	if a.cfg.Conditions != nil {
		cfg = *a.cfg.Conditions
	}
	if isFC && cfg.KVMDevicePath == "" {
		cfg.KVMDevicePath = "/dev/kvm"
	}
	defaults := a.cfg.Conditions == nil
	var physMemory worker.PhysicalMemoryObservation
	var physDisk worker.PhysicalDiskObservation
	var seq uint64
	if defaults && !c.Stale {
		physMemory, physDisk, seq = a.resources.ObservePhysicalUsage(ctx, c.ObservedAt)
	}
	var kvm, memory, disk, helper string
	if kvmProbe != nil && kvmProbe() != nil || cfg.KVMDevicePath != "" && unix.Access(cfg.KVMDevicePath, unix.R_OK|unix.W_OK) != nil {
		kvm = "KVMDeviceUnavailable"
	}
	switch psi := a.psiObservation.Load(); {
	case c.ReasonCode == "memory_limit_shrank":
		memory = "MemoryLimitShrank"
	case psi != nil && psi.decision.Supported && psi.decision.MemoryLevel == PressureLevelHigh:
		memory = "PSIMemoryHigh"
	case cfg.MemoryPressurePercent > 0 && c.Availability == "available" && utilization(c.MemoryPoolBytes-c.AvailableMemoryBytes, c.MemoryPoolBytes) >= cfg.MemoryPressurePercent:
		memory = "HighMemoryUtilization"
	}
	switch d := c.Disk; {
	case c.ReasonCode == "disk_limit_shrank":
		disk = "DiskLimitShrank"
	case cfg.DiskPressurePercent > 0 && c.Availability == "available" && d != nil && utilization(d.PoolBytes-d.AvailableBytes, d.PoolBytes) >= cfg.DiskPressurePercent:
		disk = "HighDiskUtilization"
	}
	switch {
	case admissionReason != "" && admissionReason != AdmissionFenceNodeFenced && admissionReason != AdmissionFenceBootVerify:
		helper = "EgressHelperFenced"
	case helperProbe != nil && helperProbe() != nil:
		helper = "HelperProbeFailed"
	case isFC || cfg.CheckHelperBinary:
		if f, err := os.Stat(a.cfg.Worker.Helper); err != nil || f.IsDir() || f.Mode()&0o111 == 0 {
			helper = "HelperBinaryUnavailable"
		}
	}

	// Track True transitions, not reason changes. Never hold the tracker lock
	// across a probe or take the admission mutex on the routine Info path.
	a.conditionMu.Lock()
	defer a.conditionMu.Unlock()
	if defaults {
		// Probes can finish out of order even within one sampler frame:
		// startup charges change physical headroom without changing ObservedAt.
		current := !c.Stale && ctx.Err() == nil && seq >= a.pressureSeq && !c.ObservedAt.Before(a.pressureObservedAt)
		if current {
			a.pressureObservedAt, a.pressureSeq = c.ObservedAt, seq
			if physMemory.TotalAllocatableBytes > 0 {
				a.defaultMemoryPressure = physicalPressure(physMemory.AvailableBytes, physMemory.TotalAllocatableBytes, a.defaultMemoryPressure)
			}
			if physDisk.TotalBytes > 0 {
				a.defaultDiskPressure = physicalPressure(physDisk.AvailableBytes, physDisk.TotalBytes, a.defaultDiskPressure)
			}
		}
		if memory == "" && a.defaultMemoryPressure {
			memory = "HighPhysicalMemoryUtilization"
		}
		if d := c.Disk; d != nil && disk == "" {
			// A partial capacity may still have fresh disk counters. An
			// unsampled zero is not exhaustion, and exhaustion is not a latch.
			exhausted := current && d.AvailableBytes <= 0 && (physDisk.TotalBytes > 0 || c.Availability == "available")
			if exhausted || a.defaultDiskPressure {
				disk = "HighDiskUtilization"
			}
		}
	}
	var reports []NodeConditionReport
	report := func(kind, reason string) {
		if reason == "" {
			delete(a.conditionSince, kind)
			return
		}
		since, active := a.conditionSince[kind]
		if !active {
			if a.conditionSince == nil {
				a.conditionSince = make(map[string]time.Time)
			}
			since = a.wallTime().UTC()
			a.conditionSince[kind] = since
		}
		reports = append(reports, NodeConditionReport{Type: kind, Status: ConditionTrue, Reason: reason, LastTransitionTime: since})
	}
	report(NodeConditionKVMUnavailable, kvm)
	report(NodeConditionMemoryPressure, memory)
	report(NodeConditionDiskPressure, disk)
	report(NodeConditionHelperDegraded, helper)
	templateFailure := ""
	for _, template := range a.templateCatalogList() {
		if template.LoadError != "" {
			templateFailure = template.LoadError
			break
		}
	}
	report(NodeConditionTemplateDegraded, templateFailure)
	return reports
}

func physicalPressure(available, total int64, active bool) bool {
	// At least 90% used is at most 10% free. An active condition holds at
	// 85% used (15% free). Divide first to avoid overflow or float rounding.
	if !active {
		return available <= total/10
	}
	return available <= total/20*3+total%20*3/20
}
