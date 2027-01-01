package worker

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// NativeOperationEvidence comes from the agent's authenticated intent and
// immutable completion file, not an inference from current process liveness.
type NativeOperationEvidence struct {
	Pending, Witnessed, RewindPending bool
}

type recoveryResident struct {
	found         bool
	phase, reason string
	charged       int64
	birth         RunIdentity
	exe           executableIdentity
}

func (n *NodeResources) recoveryResident(ctx context.Context, o nativeOwner) (recoveryResident, error) {
	var r recoveryResident
	var home string
	err := n.readHandle().QueryRowContext(ctx, `SELECT owner,phase,reason,charged,pid,start_ticks,uid,exe_dev,exe_ino FROM resident WHERE sid=?`, o.sid()).
		Scan(&home, &r.phase, &r.reason, &r.charged, &r.birth.PID, &r.birth.StartTicks, &r.birth.UID, &r.exe.device, &r.exe.inode)
	if errors.Is(err, sql.ErrNoRows) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	if home != o.Home {
		return r, errResidentOwner
	}
	r.found = true
	return r, nil
}

func (r recoveryResident) matches(run firecracker.RunIdentity) bool {
	return r.found && r.birth.PID > 1 && r.birth.StartTicks != 0 &&
		run == (firecracker.RunIdentity{PID: int(r.birth.PID), StartTicks: r.birth.StartTicks})
}

// RecoverNativeRuns runs under exclusive startup, on every boot. Work from the
// durable union, including owners with no helper slot or replacement resident.
// The returned SIDs must not be failed by generic reboot reclamation.
func (f *Firecracker) RecoverNativeRuns(ctx context.Context, evidence func(context.Context, string) (NativeOperationEvidence, error)) (map[string]bool, error) {
	n := f.w.resources
	n.nativeMu.RLock()
	var owners []nativeOwner
	for key, o := range n.native {
		if key == o.NativeID && o.Home == f.w.config.Home {
			owners = append(owners, o)
		}
	}
	n.nativeMu.RUnlock()
	if len(owners) == 0 {
		return nil, nil
	}
	// Standalone agents do not reserve build slots. Populate their no-NIC
	// transports before witness recovery can dial a guest by logical SID.
	f.netMu.Lock()
	var scanErr error
	if !f.netLoaded {
		scanErr = f.scanNetworksLocked(filepath.Join(f.w.config.Home, "networks"))
	}
	f.netMu.Unlock()
	if scanErr != nil {
		return nil, scanErr
	}
	driver, ok := f.driver.(fcCustodyDriver)
	if !ok {
		return nil, errIndeterminateCustody
	}
	entries, err := driver.ListEntries(ctx)
	if err != nil {
		return nil, err
	}
	inventory := make(map[string]firecracker.ListEntry, len(entries))
	for _, entry := range entries {
		if _, duplicate := inventory[entry.ID]; duplicate || f.resolveRunBinding(entry.ID).nativeID != entry.ID {
			return nil, errNativeBinding
		}
		inventory[entry.ID] = entry
	}
	protected := make(map[string]bool)
	for _, o := range owners {
		sid := o.sid()
		entry := inventory[o.NativeID]
		r, err := n.recoveryResident(ctx, o)
		if err != nil {
			return nil, err
		}
		var op NativeOperationEvidence
		if o.LogicalSID != "" {
			op, err = evidence(ctx, sid)
			if err != nil {
				return nil, err
			}
			if op.Pending || op.RewindPending {
				protected[sid] = true
			}
		}
		switch o.State {
		case nativeFilling, nativeStandby, nativeRetiring:
			// Anonymous capacity is never handed back after agent restart.
		case nativeClaiming, nativeClaimed:
			if !r.found {
				return nil, errNativeBinding
			}
			// A witness authenticates the launch operation, never the current
			// slot occupant. Fence contradictions before consulting disposition
			// or permitting normal witness adoption (including on reboot).
			verified, err := f.verifiedAliasStatus(ctx, o, r, inventoryStatus(entry))
			if err != nil {
				return nil, err
			}
			if !verified {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				protected[sid] = true
				if err := f.retainRecoveryFence(ctx, o, r); err != nil {
					return nil, err
				}
				continue
			}
			if n.NativeCustodyUnknown(sid) || n.RebootRetiredUnknownCustody(sid) {
				continue
			}
			if op.Witnessed {
				// A witness repairs the binding even when a reboot ended the
				// execution. A paused standby alone cannot release the forecast.
				var adopted *recoveryResident
				if liveNativeExecution(entry) && n.cfg.MemoryPolicy == MeasuredHeadroom && r.phase == "resident" && r.reason == "" && r.charged > 0 {
					adopted = &r
				}
				if o.State == nativeClaiming || adopted != nil {
					if err := n.transitionNative(ctx, o, nativeClaimed, adopted); err != nil {
						return nil, err
					}
				}
				continue
			}
			// Only the exact prepared birth proves non-execution. Claiming can
			// straddle resume, and an ordinary entry grants no standby proof.
			prepared := r.matches(entry.Run) && !entry.ExecutionStarted && entry.StandbyState == firecracker.StandbyPrepared
			if o.State == nativeClaimed || op.Pending || op.RewindPending || !prepared {
				if o.State == nativeClaiming {
					protected[sid] = true
				}
				continue
			}
		case nativeRewinding:
			protected[sid] = true
			verified, err := f.verifiedReplacement(ctx, o, r, entry)
			if err != nil {
				return nil, err
			}
			if verified {
				if err := n.transitionNative(ctx, o, nativeClaimed, nil); err != nil {
					return nil, err
				}
				continue
			}
			// The agent's rewind-pending journal remains authoritative for
			// retry. An unverified live replacement is not a teardown target.
			if entry.Alive {
				if err := f.retainRecoveryFence(ctx, o, r); err != nil {
					return nil, err
				}
				continue
			}
		default:
			return nil, errNativeBinding
		}
		if err := f.reapNativeOwner(ctx, o, r, entry); err != nil {
			return nil, err
		}
	}
	return protected, ctx.Err()
}

func liveNativeExecution(entry firecracker.ListEntry) bool {
	return entry.Alive && entry.ExecutionStarted && entry.StandbyState == ""
}

func (f *Firecracker) verifiedReplacement(ctx context.Context, o nativeOwner, r recoveryResident, entry firecracker.ListEntry) (bool, error) {
	registered := r.phase == "native-starting" && r.reason == startupCustodyPendingReason || r.phase == "resident" && r.reason == ""
	if !registered || !liveNativeExecution(entry) {
		return false, nil
	}
	return f.verifiedLiveNative(ctx, o, r, inventoryStatus(entry))
}

func (f *Firecracker) reapNativeOwner(ctx context.Context, o nativeOwner, r recoveryResident, entry firecracker.ListEntry) error {
	n, sid := f.w.resources, o.sid()
	if entry.ID != "" {
		network, err := f.readNetwork(sid)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			if nativeObservationError(err) != nil {
				return err
			}
			return f.retainRecoveryFence(ctx, o, r)
		}
		if err == nil && (network.Index != entry.Slot || network.Vsock != (entry.Namespace == "")) ||
			(entry.Alive || r.birth.PID != 0 && entry.Run.PID != 0) && !r.matches(entry.Run) {
			return f.retainRecoveryFence(ctx, o, r)
		}
	}
	if !entry.Alive && r.birth.PID != 0 {
		state, err := acceptedRunStateDetail(r.birth)
		if err != nil {
			return err
		}
		if state != "run-ended" {
			return f.retainRecoveryFence(ctx, o, r)
		}
	}
	var err error
	i := core.Instance{ID: sid}
	if n.NativeCustodyUnknown(sid) || n.RebootRetiredUnknownCustody(sid) {
		err = f.RemoveFenced(ctx, i)
	} else {
		var dispatched bool
		dispatched, err = f.removeVM(ctx, i, nil)
		if !dispatched && !IsIndeterminateCustody(err) {
			return err
		}
	}
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// Never convert an unproven native result into an absence settlement.
	if !r.found {
		return err
	}
	return f.retainRecoveryFence(ctx, o, r)
}

func (f *Firecracker) retainRecoveryFence(ctx context.Context, o nativeOwner, r recoveryResident) error {
	if !r.found {
		return errIndeterminateCustody
	}
	n := f.w.resources
	if err := n.RestoreCustodyFence(ctx, o.sid()); err != nil {
		return err
	}
	if !n.NativeCustodyUnknown(o.sid()) && !n.RebootRetiredUnknownCustody(o.sid()) {
		return errIndeterminateCustody
	}
	return nil
}

// FencedStandby is the only exception to agent inventory ownership. The ID
// prefix, a stale cache entry or a fence alone is not authority for a slot.
func (f *Firecracker) FencedStandby(ctx context.Context, id string) (bool, error) {
	reason, err := f.fencedStandbyReason(ctx, id)
	return reason != "", err
}

func (f *Firecracker) fencedStandbyReason(ctx context.Context, id string) (string, error) {
	n := f.w.resources
	o := n.nativeFor(id)
	if o.NativeID != id || o.LogicalSID != "" || o.Home != f.w.config.Home || !o.valid(n.identity) ||
		(!n.NativeCustodyUnknown(id) && !n.RebootRetiredUnknownCustody(id)) {
		return "", nil
	}
	var reason string
	err := n.readHandle().QueryRowContext(ctx, `SELECT r.reason FROM resident r JOIN metadata m ON m.key=?
		WHERE r.sid=? AND r.owner=? AND m.value=? AND (SELECT value FROM metadata WHERE key='pool_uuid')=?
		AND (r.reason IN (?,?) OR (r.phase='native-starting' AND r.reason IN (?,?) AND (r.pid=0 OR r.start_ticks=0)))`,
		nativeOwnerKey+id, id, o.Home, o.encoded(), o.PoolUUID, startupCustodyUnknownReason, runtimeCPUCustodyUnknownReason,
		startupCustodyPendingReason, standbyNetworkOnlyReason).Scan(&reason)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return reason, err
}
