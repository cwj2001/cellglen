package worker

import (
	"context"
	"errors"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

var _ UnexpectedExitInspector = (*Firecracker)(nil)

// ListLiveSandboxIDs takes one helper inventory, including live UFFD runs
// regardless of whether this process owns their pager.
func (f *Firecracker) ListLiveSandboxIDs(ctx context.Context) (map[string]bool, error) {
	driver, ok := f.driver.(fcCustodyDriver)
	if !ok {
		return nil, ErrUnexpectedExitUnsupported
	}
	entries, err := driver.ListEntries(ctx)
	if err != nil {
		return nil, err
	}
	live := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if entry.Alive {
			live[f.resourceSID(entry.ID)] = true
		}
	}
	return live, nil
}

// A missing helper record is not a dead run. A rewind can keep the same ID
// and slot, so both the PID and its birth time must match as well.
func (f *Firecracker) runExited(ctx context.Context, id string, slot int, run fcRun) (bool, error) {
	driver, ok := f.driver.(fcCustodyDriver)
	if !ok {
		return false, ErrUnexpectedExitUnsupported
	}
	if run.PID <= 1 || run.StartTicks == 0 {
		return false, errors.New("missing Firecracker run identity")
	}
	status, err := driver.Status(ctx, f.resolveRunBinding(id).nativeID)
	if err != nil {
		return false, err
	}
	if status.Slot != slot || fcRun(status.Run) != run {
		return false, errors.New("Firecracker slot or run identity changed")
	}
	return !status.Alive, nil
}

// InspectUnexpectedExit joins the network slot, durable resident and helper
// status before looking at optional exit metadata. No console bytes are read.
func (f *Firecracker) InspectUnexpectedExit(ctx context.Context, i core.Instance) (UnexpectedExitObservation, error) {
	var obs UnexpectedExitObservation
	if _, ok := f.driver.(fcCustodyDriver); !ok {
		return obs, ErrUnexpectedExitUnsupported
	}
	if !identifier.MatchString(i.ID) {
		return obs, errors.New("invalid instance ID")
	}
	n, err := f.readNetwork(i.ID)
	if err != nil {
		return obs, err
	}
	run, found, err := f.w.resources.ResidentRunIdentity(ctx, i.ID, f.w.config.Home)
	if err != nil {
		return obs, err
	}
	if !found {
		return obs, errors.New("missing Firecracker resident")
	}
	dead, err := f.runExited(ctx, i.ID, n.Index, fcRun{PID: int(run.PID), StartTicks: run.StartTicks})
	if err != nil || !dead {
		return obs, err
	}
	obs = UnexpectedExitObservation{Exited: true, Run: run, ObservedAt: time.Now().UTC(), Reason: "process_missing"}
	if exit := f.readVMExitMetadata(ctx, i.ID); exit != nil {
		obs.Reason, obs.OOMKilled = exit.Reason, exit.OOMKilled
		obs.Signal, obs.ExitCode = exit.Signal, exit.ExitCode
	}
	if err := ctx.Err(); err != nil {
		return UnexpectedExitObservation{}, err
	}
	return obs, nil
}
