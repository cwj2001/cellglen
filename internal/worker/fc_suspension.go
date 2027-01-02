package worker

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/phasetrace"
)

var _ SuspensionEngine = (*Firecracker)(nil)

// fcSuspensionRun proves the accepted VMM run recorded by the node resource
// ledger is the live process owning this VM directory. The worker witness
// (suspension-<sid>.json) records phases; the node journal stays authoritative.
func (f *Firecracker) fcSuspensionRun(ctx context.Context, i core.Instance) (RunIdentity, error) {
	if b := f.resolveRunBinding(i.ID); b.nativeID != b.resourceSID {
		st, resident, err := f.aliasStatus(ctx, b, nil, false)
		if err != nil {
			return RunIdentity{}, err
		}
		if !st.Alive {
			return RunIdentity{}, errors.New("aliased Firecracker execution is not live")
		}
		return resident.birth, nil
	}
	run, tracked, err := f.w.resources.residentIdentityContext(ctx, i.ID, f.Config().Home)
	if err != nil {
		return RunIdentity{}, err
	}
	state, reason := acceptedRunStateDetail(run)
	if !tracked || state != "accepted-run-live" {
		if reason != nil {
			return RunIdentity{}, fmt.Errorf("original accepted Firecracker execution is not live: %s: %w", state, reason)
		}
		return RunIdentity{}, fmt.Errorf("original accepted Firecracker execution is not live: %s", state)
	}
	// Register accepts the exact spawn reply, which the helper durably saved.
	// Slot/id custody cannot be replaced while that PID+start-ticks is live:
	// spawn requires the old VMM dead, and slot release also requires absence.
	// A second helper status/Alive check therefore adds no ownership evidence.
	return run, nil
}

// fcVMState observes the VMM's last completed transition. It never settles an
// uncertain mutation by itself; callers pair it with the witness phase.
func (f *Firecracker) fcVMState(ctx context.Context, i core.Instance, want string) error {
	state, err := f.driver.State(ctx, f.resolveRunBinding(i.ID).nativeID)
	if err != nil {
		return err
	}
	if state != want {
		return errors.New("Firecracker VM state is " + state + ", expected " + want)
	}
	return nil
}

func (f *Firecracker) BeginResidentResume(ctx context.Context, i core.Instance, intent SuspensionIntent) (context.Context, func(), error) {
	if err := validateSuspensionIntent(intent, "paused"); err != nil {
		return nil, nil, err
	}
	run, cancel := f.w.suspensionOperation(ctx, i)
	if err := run.Err(); err != nil {
		cancel()
		return nil, nil, err
	}
	return run, cancel, nil
}

func (f *Firecracker) pauseVM(ctx context.Context, sid string) error {
	defer phasetrace.StartFromContext(ctx, phasetrace.CategoryHibernate, "pause_vm").End()
	return f.driver.Pause(ctx, f.resolveRunBinding(sid).nativeID)
}

func (f *Firecracker) PauseResident(ctx context.Context, i core.Instance, intent SuspensionIntent) (err error) {
	return f.pauseResident(ctx, i, intent, false)
}

// PauseResidentPortable additionally binds the frozen envd identity, which for
// Firecracker is the immutable template's baked envd digest.
func (f *Firecracker) PauseResidentPortable(ctx context.Context, i core.Instance, intent SuspensionIntent) error {
	return f.pauseResident(ctx, i, intent, true)
}

func (f *Firecracker) pauseResident(ctx context.Context, i core.Instance, intent SuspensionIntent, portable bool) (err error) {
	defer func() { fcSuspensionLog(i, "pause", err) }()
	if err := validateSuspensionIntent(intent, "ready"); err != nil {
		return err
	}
	if intent.OperationKey != intent.FreezeKey {
		return errors.New("pause operation must own the original freeze key")
	}
	if err := f.validateSuspension(ctx, i); err != nil {
		return err
	}
	ctx, cancel := f.w.suspensionOperation(ctx, i)
	defer cancel()
	run, err := f.fcSuspensionRun(ctx, i)
	if err != nil {
		return err
	}
	record, err := f.w.readSuspension(i)
	if err != nil {
		return err
	}
	if record != nil && record.Run != run {
		return errors.New("suspension native execution changed")
	}
	if record == nil || record.Phase == "running" {
		if record != nil && record.FreezeKey == intent.FreezeKey {
			return errors.New("completed suspension cycle cannot be paused again with its old operation")
		}
		cycle := uint64(1)
		if record != nil {
			cycle = record.Cycle + 1
		}
		record = &suspensionWitness{Version: 2, Identity: suspensionIdentity(i), Run: run, Cycle: cycle, Phase: "freeze-intent", FreezeKey: intent.FreezeKey, OperationKey: intent.OperationKey}
		n, err := f.readNetwork(i.ID)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if len(n.SharedDirs) != 0 {
			record.SharedDirs, record.SharedFSSlot = n.SharedDirs, n.Index
		}
		if portable {
			t, terr := f.templateIdentityFor(i.TemplateID)
			if terr != nil {
				return terr
			}
			record.FrozenEnvdSHA256, record.Version = t.EnvdSHA256, 3
		}
		if err = f.w.writeSuspension(i, record); err != nil {
			return err
		}
	}
	if record.FreezeKey != intent.FreezeKey || record.OperationKey != intent.OperationKey {
		return errors.New("pause redelivery differs from the accepted operation")
	}
	drives, _ := ctx.Value(fcVolumeDrivesKey{}).([]FCVolumeDrive)
	if record.Phase == "freeze-intent" {
		// Freeze is idempotent in envd; redelivery after a lost ACK is safe.
		if err = f.w.freeze(ctx, i); err != nil {
			return err
		}
		record.Phase = "pause-intent"
		if len(drives) != 0 {
			record.Phase = "sync-volumes-intent"
		}
		if err = f.w.writeSuspension(i, record); err != nil {
			return err
		}
	}
	if record.Phase == "sync-volumes-intent" {
		// The workload is frozen, but envd is still running. Sync may be
		// replayed until pause-intent is durable; never access the guest
		// after that, since PATCH /vm may already have landed.
		syncCtx, syncCancel := context.WithTimeout(ctx, 5*time.Second)
		syncErr := f.SyncGuestVolumeDrives(syncCtx, i, drives)
		syncCancel()
		if syncErr != nil && ctx.Err() != nil {
			// Preserve sync intent for redelivery. Only a guest failure or
			// the shorter sync deadline can degrade a still-live pause.
			return ctx.Err()
		}
		record.VolumesSynced = len(drives) != 0 && f.mountGuestVolumes && syncErr == nil
		record.Phase = "pause-intent"
		if err = f.w.writeSuspension(i, record); err != nil {
			return err
		}
	}
	if record.Phase == "paused" {
		return f.ProveResidentPaused(ctx, i)
	}
	if record.Phase != "pause-intent" {
		return errors.New("another suspension transition remains unsettled")
	}
	if len(record.SharedDirs) != 0 {
		if err = f.setSharedFSPaused(i.ID, true); err != nil {
			return err
		}
	}
	// PATCH /vm Paused is idempotent on an already paused VMM.
	if err = f.pauseVM(ctx, i.ID); err != nil {
		return err
	}
	f.EvictVsock(i.ID)
	record.Phase = "paused"
	if err = f.w.writeSuspension(i, record); err != nil {
		return err
	}
	return errors.Join(ctx.Err(), f.validateSuspension(ctx, i))
}

// ResidentVolumesSynced reports durable freeze-cut evidence for a proven
// resident pause. The caller must independently prove custody of the VMM.
func (f *Firecracker) ResidentVolumesSynced(i core.Instance) bool {
	record, err := f.w.readSuspension(i)
	if err != nil || record == nil || !record.VolumesSynced {
		return false
	}
	switch record.Phase {
	case "paused", "capture-intent", "captured":
		return true
	default:
		return false
	}
}

func (f *Firecracker) ProveResidentPaused(ctx context.Context, i core.Instance) error {
	if err := f.validateSuspension(ctx, i); err != nil {
		return err
	}
	run, err := f.fcSuspensionRun(ctx, i)
	if err != nil {
		return err
	}
	record, err := f.w.readSuspension(i)
	if err != nil {
		return err
	}
	if record == nil || record.Run != run || (record.Phase != "paused" && record.Phase != "capture-intent" && record.Phase != "captured") {
		return errors.New("platform-owned Firecracker pause ACK is not proven")
	}
	if err := f.fcVMState(ctx, i, "Paused"); err != nil {
		return err
	}
	return f.proveSharedFS(i.ID, record)
}

func (f *Firecracker) ProveResidentRunning(ctx context.Context, i core.Instance) error {
	if err := f.validateSuspension(ctx, i); err != nil {
		return err
	}
	ctx, cancel := f.w.suspensionOperation(ctx, i)
	defer cancel()
	if _, err := f.fcSuspensionRun(ctx, i); err != nil {
		return err
	}
	if err := f.fcVMState(ctx, i, "Running"); err != nil {
		return err
	}
	if err := f.proveSharedFS(i.ID, nil); err != nil {
		return err
	}
	return f.w.expect(ctx, i, http.MethodGet, "/health", i.AccessToken, nil, http.StatusNoContent)
}

func (f *Firecracker) ResumeResident(ctx context.Context, i core.Instance, storage core.Storage, intent SuspensionIntent) (err error) {
	defer func() { fcSuspensionLog(i, "resume", err) }()
	if err := validateSuspensionIntent(intent, "paused"); err != nil {
		return err
	}
	if err := f.validateSuspension(ctx, i); err != nil {
		return err
	}
	if err := validateInstanceStorage(i, storage); err != nil {
		return err
	}
	ctx, cancel := f.w.suspensionOperation(ctx, i)
	defer cancel()
	run, err := f.fcSuspensionRun(ctx, i)
	if err != nil {
		return err
	}
	record, err := f.w.readSuspension(i)
	if err != nil {
		return err
	}
	if record == nil || record.Run != run {
		return errors.New("platform-owned suspended execution is not proven")
	}
	if record.FreezeKey != intent.FreezeKey {
		return errors.New("resume freeze provenance differs from the accepted cycle")
	}
	if record.Phase != "paused" && record.OperationKey != intent.OperationKey {
		return errors.New("resume redelivery differs from the accepted operation")
	}
	if record.Phase == "paused" {
		if err = f.fcVMState(ctx, i, "Paused"); err != nil {
			return err
		}
		record.Phase, record.OperationKey = "resume-intent", intent.OperationKey
		if err = f.w.writeSuspension(i, record); err != nil {
			return err
		}
	}
	if record.Phase != "resume-intent" && record.Phase != "thaw-intent" && record.Phase != "running" {
		return errors.New("another suspension transition remains unsettled")
	}
	reconnect := len(record.SharedDirs) != 0 && !f.sharedFSActive(i.ID)
	if reconnect {
		if err = f.validateSharedFS(record.SharedDirs); err != nil {
			return err
		}
		if err = f.setSharedFSPaused(i.ID, false); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				err = errors.Join(err, f.setSharedFSPaused(i.ID, true))
			}
		}()
	}
	if record.Phase == "resume-intent" {
		// PATCH /vm Resumed is idempotent on a running VMM.
		if err = f.driver.Resume(ctx, f.resolveRunBinding(i.ID).nativeID); err != nil {
			return err
		}
	}
	if reconnect {
		if err = f.w.bootstrapSharedFS(ctx, i, record.SharedDirs, true); err != nil {
			return err
		}
	}
	if record.Phase == "resume-intent" {
		record.Phase = "thaw-intent"
		if err = f.w.writeSuspension(i, record); err != nil {
			return err
		}
	}
	if record.Phase == "thaw-intent" {
		if err = f.Unfreeze(ctx, i); err != nil {
			return err
		}
	}
	if err = f.fcVMState(ctx, i, "Running"); err != nil {
		return err
	}
	if err = f.w.expect(ctx, i, http.MethodGet, "/health", i.AccessToken, nil, http.StatusNoContent); err != nil {
		return err
	}
	record.Phase = "running"
	if err = f.w.writeSuspension(i, record); err != nil {
		return err
	}
	return errors.Join(ctx.Err(), f.validateSuspension(ctx, i))
}

// CaptureSuspended snapshots the already paused VM without contacting envd or
// thawing it. The capture intent is never replayed: the node reconciles the ref.
func (f *Firecracker) CaptureSuspended(ctx context.Context, i core.Instance, snapshotID string, intent SuspensionIntent) (ref string, err error) {
	defer func() { fcSuspensionLog(i, "capture", err) }()
	if err := validateSuspensionIntent(intent, "ready", "paused"); err != nil {
		return "", err
	}
	if !identifier.MatchString(snapshotID) {
		return "", errors.New("invalid snapshot identifier")
	}
	if err := f.ProveResidentPaused(ctx, i); err != nil {
		return "", err
	}
	ctx, cancel := f.w.suspensionOperation(ctx, i)
	defer cancel()
	record, err := f.w.readSuspension(i)
	if err != nil {
		return "", err
	}
	if record.Phase != "paused" || record.FreezeKey != intent.FreezeKey {
		return "", errors.New("suspended capture already entered; reconcile exact artifact")
	}
	cacheClaim, err := f.reserveHibernation(ctx, i, snapshotID)
	if err != nil {
		return "", err
	}
	record.Phase, record.SnapshotID, record.OperationKey = "capture-intent", snapshotID, intent.OperationKey
	if err = f.w.writeSuspension(i, record); err != nil {
		if cacheClaim != nil {
			_ = cacheClaim.Release()
		}
		return "", &StartupError{cause: err, stage: "node resources", cleanupComplete: true, nativeStarted: false}
	}
	dir := filepath.Join(f.Config().Home, "snapshots", snapshotID)
	if err = os.Mkdir(dir, 0700); err == nil {
		err = f.captureHibernation(ctx, i, dir, cacheClaim)
	}
	if err != nil {
		return "", errors.Join(err, cacheClaim.MarkUnknown("suspended-capture-incomplete"))
	}
	ref = "platform-" + snapshotID + ":capture"
	if err = f.ProveResidentPaused(ctx, i); err != nil {
		return "", err
	}
	record.Phase = "captured"
	if err = f.w.writeSuspension(i, record); err != nil {
		return "", err
	}
	return ref, nil
}

func (f *Firecracker) reserveHibernation(ctx context.Context, i core.Instance, snapshotID string) (*DiskCacheClaim, error) {
	if !f.w.resources.DiskQuotaEnabled() {
		return nil, nil
	}
	size, err := fcHibernationCacheBytes(i.DiskSizeMB, i.MemoryMB)
	var claim *DiskCacheClaim
	if err == nil {
		claim, err = f.w.resources.ReserveCache(ctx, "snapshot:"+snapshotID, DiskCacheSnapshot, f.w.config.Home, size, DefaultSnapshotHostInodes)
	}
	if err != nil {
		return nil, &StartupError{cause: err, stage: "node resources", cleanupComplete: true}
	}
	return claim, nil
}

// The caller exclusively created dir and owns its cleanup or reconciliation.
func (f *Firecracker) captureHibernation(ctx context.Context, i core.Instance, dir string, claim *DiskCacheClaim) error {
	nativeID := f.resolveRunBinding(i.ID).nativeID
	vm := f.vmDirByNativeID(nativeID)
	geom, err := validateFCRootfsWithQuota(vm, i.DiskSizeMB, f.w.resources)
	if err != nil {
		return err
	}
	source := fcHibernationSource{
		rootfs: filepath.Join(vm, "rootfs.ext4"), templateID: i.TemplateID, inodes: uint32(geom.InodesCount),
		cache: f.sharedChunkCache(), resources: f.w.resources,
	}
	// Missing origins (old workers), evicted templates and mismatches require
	// a self-contained Full. Only known balloon discards turn dirty holes into zeroes.
	o, originErr := f.readVMOriginByNativeID(nativeID)
	if originErr == nil && o.BaseSnapshotID != "" && fcFileHasSize(source.rootfs, o.BaseRootfsBytes) {
		defer f.releaseTemplate(f.pinTemplateBase(o.BaseSnapshotID))
		source.base, _ = o.fcSnapshotBase.open(ctx, filepath.Join(f.Config().Home, "snapshots", o.BaseSnapshotID))
		defer source.base.close()
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if source.base != nil {
		source.hotChunks = f.sealHotChunkHint(nativeID)
	}
	// Only staging files depend on exact SEEK_DATA/SEEK_HOLE semantics.
	source.dirtyRAM = source.base != nil && !o.DirtyBitmapReset && o.ParentFullMemPath == "" &&
		f.supportsExact4KSparse(vm) && f.supportsExact4KSparse(filepath.Dir(dir))
	capture := f.driver.CreateEphemeralSnapshot
	if source.dirtyRAM {
		capture = f.driver.CreateEphemeralDiffSnapshot
		if o.ParentMemDiffFile != "" {
			source.parentMemDiffPath = filepath.Join(vm, o.ParentMemDiffFile)
			source.parent = o.ParentMemPayload
		}
	}
	span := phasetrace.StartFromContext(ctx, phasetrace.CategoryHibernate, "snapshot_create")
	err = capture(ctx, nativeID, dir)
	span.End()
	if err != nil {
		return err
	}
	if source.dirtyRAM {
		if h := f.uffdHandler(nativeID); h != nil {
			source.removed = h.RemovedRanges()
		}
	}
	span = phasetrace.StartFromContext(ctx, phasetrace.CategoryHibernate, "encode_diff")
	m, err := source.encode(ctx, dir)
	span.End()
	if err != nil {
		return err
	}
	if err = f.writeCaptureDescriptor(dir, i, m.sizes()); err != nil {
		return err
	}
	for _, name := range fcCheckpointFiles {
		if err = os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err = writeSynced(filepath.Join(dir, "complete")); err != nil {
		return err
	}
	if claim != nil {
		actual := fcSnapshotActualBytes(dir)
		if actual < 0 {
			return errors.New("cannot measure Firecracker hibernation")
		}
		if err = claim.Commit(actual, 7); err != nil {
			return err
		}
		return claim.Shrink(actual)
	}
	return nil
}

// writeSynced publishes a completion marker durably: file and directory fsync.
func writeSynced(path string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write([]byte("1\n"))
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (f *Firecracker) RestoreSuspended(ctx context.Context, i core.Instance, storage core.Storage, s core.Snapshot, intent SuspensionIntent) (err error) {
	defer func() { fcSuspensionLog(i, "restore", err) }()
	if err := validateSuspensionIntent(intent, "hibernated"); err != nil {
		return err
	}
	if err := f.validateSuspension(ctx, i); err != nil {
		return err
	}
	if s.SourceID != i.ID || s.AccessToken != i.AccessToken || s.Owner != i.Owner {
		return errors.New("hibernation source, token or execution owner mismatch")
	}
	record, err := f.w.readSuspension(i)
	if err != nil {
		return err
	}
	if record == nil || record.SnapshotID != s.ID || acceptedRunState(record.Run) != "run-ended" || record.FreezeKey != intent.FreezeKey || (record.Phase != "captured" && record.Phase != "capture-intent") {
		return errors.New("hibernation restore already entered or custody is not proven")
	}
	if err = f.ProveSnapshot(ctx, s); err != nil {
		return err
	}
	// Refuse before entering restore-intent so the captured witness stays intact.
	d, err := readFCMemoryRestoreDescriptor(filepath.Join(f.Config().Home, "snapshots", s.ID))
	if err != nil {
		return err
	}
	record.Phase, record.OperationKey = "restore-intent", intent.OperationKey
	if err = f.w.writeSuspension(i, record); err != nil {
		return err
	}
	if _, err = f.startVM(ctx, i, storage, &s, record, nil, &d); err != nil {
		var startup *StartupError
		if errors.As(err, &startup) && startup.CleanupComplete() {
			record.Phase = "captured"
			err = errors.Join(err, f.w.writeSuspension(i, record))
		}
		return err
	}
	return nil
}

// ProveSuspensionRunning requires the retained witness for this exact cycle;
// envd health alone is reachable while the workload freezer is still set.
func (f *Firecracker) ProveSuspensionRunning(ctx context.Context, i core.Instance, storage core.Storage, intent SuspensionIntent) (core.LifecycleResult, error) {
	if err := validateSuspensionIntent(intent, "paused", "hibernated"); err != nil {
		return core.LifecycleResult{}, err
	}
	if err := f.validateSuspension(ctx, i); err != nil {
		return core.LifecycleResult{}, err
	}
	if err := validateInstanceStorage(i, storage); err != nil {
		return core.LifecycleResult{}, err
	}
	run, err := f.fcSuspensionRun(ctx, i)
	if err != nil {
		return core.LifecycleResult{}, err
	}
	record, err := f.w.readSuspension(i)
	if err != nil {
		return core.LifecycleResult{}, err
	}
	if record == nil || record.Run != run || record.Phase != "running" || record.OperationKey != intent.OperationKey || record.FreezeKey != intent.FreezeKey {
		return core.LifecycleResult{}, errors.New("Firecracker resume and workload thaw completion are not proven")
	}
	if len(record.SharedDirs) != 0 && !f.sharedFSActive(i.ID) {
		return core.LifecycleResult{}, errors.New("Firecracker shared directory listener unavailable")
	}
	ctx, cancel := f.w.suspensionOperation(ctx, i)
	defer cancel()
	if err = f.fcVMState(ctx, i, "Running"); err != nil {
		return core.LifecycleResult{}, err
	}
	health, err := f.w.expectResponse(ctx, i, http.MethodGet, "/health", i.AccessToken, nil, http.StatusNoContent)
	if err != nil {
		return core.LifecycleResult{}, err
	}
	if intent.Origin == "hibernated" {
		if i.StorageMode == "none" {
			err = f.w.expect(ctx, i, http.MethodGet, "/files?path=%2Fetc%2Fhostname", i.AccessToken, nil, http.StatusOK)
		} else {
			err = f.w.readStorageMarker(ctx, i, storage, i.AccessToken)
		}
		if err != nil {
			return core.LifecycleResult{}, err
		}
	}
	return core.LifecycleResult{EnvdVersion: health.envdVersion}, errors.Join(ctx.Err(), f.validateSuspension(ctx, i))
}

// ProveInstanceAbsent: no live accepted run, no VMM, no VM directory, no network.
func (f *Firecracker) ProveInstanceAbsent(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !identifier.MatchString(id) {
		return errors.New("invalid absence identity")
	}
	if f.w.resources.NativeCustodyUnknown(id) {
		return f.proveFencedInstanceAbsent(ctx, id)
	}
	return f.verifyInstanceAbsence(ctx, id, false, false)
}

// ConfirmInstanceAbsent rechecks the observation under the removal guard and
// releases the physical retirement reservation only after durable settlement.
func (f *Firecracker) ConfirmInstanceAbsent(ctx context.Context, id, home string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !identifier.MatchString(id) {
		return errors.New("invalid absence identity")
	}
	if home != f.w.config.Home {
		return errResidentOwner
	}
	resources := f.w.resources
	if err := resources.beginResidentRemoval(id, home, false); err != nil {
		return err
	}
	defer resources.endResidentRemoval(id)

	nativeID := f.resolveRunBinding(id).nativeID
	f.netMu.RLock()
	slot := f.retiringNet[nativeID]
	f.netMu.RUnlock()
	if slot != 0 && nativeID != id {
		// Settlement deletes the alias before the reserved slot is released.
		// Exclude a new claim of the physical ID across that cut as well.
		if err := resources.beginResidentProof(nativeID); err != nil {
			return err
		}
		defer resources.endResidentRemoval(nativeID)
	}
	fenced := resources.NativeCustodyUnknown(id)
	if err := f.verifyInstanceAbsence(ctx, id, fenced, true); err != nil {
		return err
	}
	if err := resources.settleResidentRemoval(id, home, fenced, false); err != nil {
		return err
	}
	if slot != 0 {
		f.releaseNetworkIndex(nativeID, slot)
	}
	return nil
}

// A fenced check requires the caller to hold the resident guard. A passive
// proof may observe a dead helper slot, but settlement cannot recycle it.
func (f *Firecracker) verifyInstanceAbsence(ctx context.Context, id string, fenced, confirming bool) error {
	if fenced {
		st, _, err := f.proveFencedRunEnded(ctx, id, f.resolveRunBinding(id).nativeID)
		if err != nil {
			return err
		}
		if confirming && st.Slot != 0 {
			return errIndeterminateCustody
		}
	} else {
		run, tracked, err := f.w.resources.residentIdentityContext(ctx, id, f.w.config.Home)
		if err != nil {
			return err
		}
		if tracked && acceptedRunState(run) != "run-ended" {
			return errors.New("accepted run absence unproven")
		}
		nativeID := f.resolveRunBinding(id).nativeID
		if driver, ok := f.driver.(fcCustodyDriver); ok {
			st, err := driver.Status(ctx, nativeID)
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			if err != nil || st.Alive || confirming && st.Slot != 0 {
				return errors.New("Firecracker VM absence unproven")
			}
		} else if confirming {
			return errIndeterminateCustody
		} else if _, alive, err := f.driver.Alive(nativeID); err != nil || alive {
			return errors.New("Firecracker VM absence unproven")
		}
	}
	if err := f.proveNoVMResidue(id); err != nil {
		return err
	}
	return ctx.Err()
}

// ProveSnapshot verifies the exact published capture without mutating it.
func (f *Firecracker) ProveSnapshot(ctx context.Context, s core.Snapshot) error {
	id, err := fcSnapshotID(s.EngineRef)
	if err != nil || id != s.ID || len(s.AccessToken) < 32 || core.ValidateStorageMode(s.StorageMode, s.StorageBindingID) != nil {
		return errors.New("invalid snapshot identity")
	}
	dir := filepath.Join(f.Config().Home, "snapshots", id)
	compact, err := readFCHibernation(dir)
	if err != nil {
		return err
	}
	if compact != nil {
		defer f.releaseTemplate(f.pinTemplateBase(compact.BaseSnapshotID))
		return compact.prove(ctx, dir)
	}
	for _, name := range []string{"complete", "rootfs.ext4", "snapshot.mem", "snapshot.state"} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return errors.New("Firecracker capture artifact not proven")
		}
	}
	return nil
}

// ForgetSuspension shares the witness store with the native backend.
func (f *Firecracker) ForgetSuspension(ctx context.Context, i core.Instance) error {
	return f.w.ForgetSuspension(ctx, i)
}

// fcSuspensionLog reports a failed suspension transition for operators. Worker
// errors here are fixed strings or VMM/envd status text, never credentials.
func fcSuspensionLog(i core.Instance, op string, err error) {
	if err == nil {
		return
	}
	sid := sha256.Sum256([]byte(i.ID))
	log.Printf("firecracker_suspension sid_sha256=%x op=%s outcome=failed error=%q", sid[:8], op, err.Error())
}

func (f *Firecracker) supportsExact4KSparse(dir string) bool {
	if f.sparse4KProbe != nil {
		return f.sparse4KProbe(dir)
	}
	return fcSupportsExact4KSparse(dir)
}

// ProveSnapshotAbsent proves no published or partial capture remains.
func (f *Firecracker) ProveSnapshotAbsent(ctx context.Context, id string) error {
	if !identifier.MatchString(id) {
		return errors.New("invalid snapshot absence identity")
	}
	if _, err := os.Lstat(filepath.Join(f.Config().Home, "snapshots", id)); !os.IsNotExist(err) {
		return errors.New("Firecracker capture artifact remains")
	}
	return nil
}
