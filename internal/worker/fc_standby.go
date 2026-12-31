package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// Standby identifies one anonymous, prepared VM and its immutable reservation.
// A pool hands it to ProvisionStandby once; it cannot be returned after a pop.
type Standby struct {
	NativeID, TemplateID, TemplateIdentity string
	Geometry                               StandbyGeometry
	Birth                                  RunIdentity
	Slot                                   int
}

var (
	// ErrStandbyNotTransferred permits a normal launch only after the unbound standby was retired.
	ErrStandbyNotTransferred = errors.New("standby retired before transfer")
	// ErrStandbyRejected permits a normal launch only after verified pre-resume rejection and retirement.
	ErrStandbyRejected = errors.New("standby rejected before resume and retired")
	errStandbyTemplate = errors.New("standby requires a resident file-backed vsock template")
)

type fcStandbyDriver interface {
	fcCustodyDriver
	fcDeadSlotCleaner
	fcRewindStopper
	PrepareStandby(context.Context, string, fcSnapshot, string, fcNetwork, RuntimeCPUPlacement) (fcRun, error)
	ClaimStandby(context.Context, string, int, firecracker.RunIdentity, firecracker.ClaimConfiguration) error
}

// StandbyTemplate checks only already published local content for this admitted
// manifest identity. Lookup doesn't materialize, download, or change backend.
func (f *Firecracker) StandbyTemplate(templateID, identity string) (TemplateMetadata, bool) {
	tpl, registered := f.registeredTemplate(templateID)
	if !registered && len(f.w.config.Templates) == 0 {
		tpl = fcValidatedTemplate{cacheDir: f.template, identity: f.validatedIdentity, manifest: f.validatedTemplate, appManifest: f.w.templateManifest}
	}
	if !f.standbyTemplateReady(tpl, identity) {
		return TemplateMetadata{}, false
	}
	return fcTemplateMetadata(tpl), true
}

func (f *Firecracker) standbyTemplateReady(tpl fcValidatedTemplate, identity string) bool {
	if tpl.identity != identity || !tpl.manifest.Vsock || tpl.loadFailed || tpl.manifest.BaseImageSHA256 != "" && f.BaseStore == nil ||
		!firecracker.IsTemplateSnapshotID(fcTemplateBasePrefix+identity) || tpl.cacheDir != f.templateBundleDir(identity) {
		return false
	}
	backend, err := f.resolveMemBackend()
	if err != nil || backend != firecracker.MemBackendFile && backend != firecracker.MemBackendHybrid {
		return false
	}
	if info, err := os.Lstat(tpl.cacheDir); err != nil || !info.IsDir() {
		return false
	}
	for _, artifact := range templateRestoreArtifacts(tpl.manifest) {
		if artifact.bytes <= 0 || !fcFileHasSize(filepath.Join(tpl.cacheDir, artifact.name), artifact.bytes) {
			return false
		}
	}
	return true
}

// PrepareStandby reserves and loads a fresh VM, without entering the guest or
// handing the monitor socket over. Only a settled, registered birth is returned.
func (f *Firecracker) PrepareStandby(ctx context.Context, nativeID, templateID, identity string) (result *Standby, err error) {
	driver, ok := f.driver.(fcStandbyDriver)
	if !ok || !standbyIDPattern.MatchString(nativeID) {
		return nil, errNativeBinding
	}
	tpl, _ := f.pinTemplate(templateID)
	defer f.releaseTemplate(tpl.cache)
	if !f.standbyTemplateReady(tpl, identity) {
		return nil, errStandbyTemplate
	}
	n, m := f.w.resources, tpl.manifest
	verified, err := verifyFCRootfs(tpl.cacheDir, m.DiskSizeMB, n)
	if err != nil {
		return nil, err
	}
	standby := Standby{NativeID: nativeID, TemplateID: templateID, TemplateIdentity: identity,
		Geometry: StandbyGeometry{VCPUs: m.VCPUs, MemoryBytes: int64(m.MemMiB) << 20}}
	if n.DiskQuotaEnabled() {
		standby.Geometry.DiskBytes = SandboxDiskDemand(m.DiskSizeMB)
		standby.Geometry.DiskInodes = n.SandboxHostInodeDemand()
		standby.Geometry.GuestInodes = int64(verified.Geometry().InodesCount)
	}
	stage := "node resources"
	claim, err := n.AcquireStandby(ctx, nativeID, f.w.config.Home, standby.Geometry)
	if err != nil {
		unknown := IsIndeterminateCustody(err) || errors.Is(err, errLedgerCommitUnproven)
		return nil, &StartupError{cause: err, stage: stage, cleanupComplete: !unknown, indeterminateCustody: unknown}
	}
	stage = "native restore"
	var run fcRun
	var entered, unproven, finishing bool
	i := core.Instance{ID: nativeID}
	defer func() {
		if err == nil {
			return
		}
		if unproven {
			err = claim.markNativeCustodyUnknown(err)
		}
		if !finishing {
			settleErr := claim.Finish(entered, false)
			unproven = unproven || settleErr != nil
			err = errors.Join(err, settleErr)
		} else {
			// Finish may retain exclusion for a retry, or publish a fence.
			// Do not remove based on a failed readiness settlement.
			unproven = true
			if !IsIndeterminateCustody(err) {
				err = errors.Join(err, n.markNativeCustodyUnknown(nativeID, err))
			}
		}
		if entered && !unproven && !IsIndeterminateCustody(err) {
			cleanup, cancel := f.w.operation(context.WithoutCancel(ctx))
			retireErr := f.retireStandby(cleanup, i, standby, run, nativeFilling, true, nil)
			cancel()
			unproven = retireErr != nil
			err = errors.Join(err, retireErr)
		}
		unproven = unproven || IsIndeterminateCustody(err)
		err = &StartupError{cause: err, stage: stage, cleanupComplete: !unproven, nativeStarted: entered, indeterminateCustody: unproven}
	}()

	// Fail before mutation if this ID already has local or helper custody.
	if err = f.proveNoVMResidue(nativeID); err != nil {
		return nil, err
	}
	if st, statusErr := driver.Status(ctx, nativeID); statusErr != nil || st != (firecracker.Status{}) {
		return nil, errors.Join(errIndeterminateCustody, statusErr)
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = claim.BeginNative(); err != nil {
		return nil, err
	}
	entered = true
	var network fcNetwork
	// Anonymous preparation must not evict another standby to acquire a slot.
	network, err = f.reserveSlot(nativeID, fcNetwork{Vsock: true, BaseImageSHA256: m.BaseImageSHA256, RootfsInit: &m.Init})
	if err != nil {
		// A failed publication can leave a visible record without authority
		// to remove it. Never delete a record that this attempt didn't acquire.
		_, statErr := os.Lstat(f.netPathByNativeID(nativeID))
		unproven = !errors.Is(statErr, os.ErrNotExist)
		return nil, err
	}
	standby.Slot = network.Index
	input := fcSnapshot{
		Mem: filepath.Join(tpl.cacheDir, "snapshot.mem"), State: filepath.Join(tpl.cacheDir, "snapshot.state"), VolumeSlots: m.VolumeSlots,
		Vsock: &firecracker.VsockConfig{GuestCID: firecracker.VsockMinGuestCID, UDSPath: firecracker.JailVsockSock},
	}
	if m.BaseImageSHA256 != "" {
		if err = f.pinSnapshotBase(m.BaseImageSHA256, "vm:"+nativeID); err != nil {
			return nil, err
		}
		path, baseErr := f.sharedDrive(ctx, m.BaseImageSHA256)
		if baseErr != nil {
			return nil, baseErr
		}
		input.ReadOnlyDrives = []string{path}
	}
	dir := f.vmDirByNativeID(nativeID)
	if err = os.Mkdir(dir, 0700); err != nil {
		unproven = errors.Is(err, os.ErrExist)
		return nil, err
	}
	disk := filepath.Join(dir, "rootfs.ext4")
	if err = cloneFCRootfs(ctx, f.driver, filepath.Join(tpl.cacheDir, "rootfs.ext4"), disk, verified); err != nil {
		return nil, err
	}
	// Install the durable edge before the helper can open the template.
	if err = f.recordVMOrigin(i, nil, input.Mem, nil, tpl); err != nil {
		return nil, err
	}
	placement, err := claim.nativePlacement()
	if err != nil {
		return nil, err
	}
	run, err = driver.PrepareStandby(ctx, nativeID, input, disk, network, placement)
	if err != nil {
		unproven = firecracker.SpawnACKLost(err)
		return nil, err
	}
	uid, uidErr := processUID(run.PID)
	_, unproven, err = f.registerVMRun(claim, standby.Slot, run, uid, uidErr)
	if err != nil {
		return nil, err
	}
	standby.Birth = RunIdentity{PID: uint32(run.PID), StartTicks: run.StartTicks, UID: uid}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	finishing = true
	if err = claim.Finish(true, true); err != nil {
		return nil, err
	}
	return &standby, nil
}

// ProvisionStandby consumes the anonymous startup without starting a second
// VMM. Only positive non-execution proof plus retirement authorizes replay.
func (f *Firecracker) ProvisionStandby(ctx context.Context, i core.Instance, s core.Storage, standby *Standby) (core.LifecycleResult, error) {
	return f.provisionStandby(ctx, i, s, standby, f.ClaimStandby)
}

func (f *Firecracker) provisionStandby(ctx context.Context, i core.Instance, s core.Storage, standby *Standby, transfer func(context.Context, string, string, StandbyGeometry, RunIdentity) (*TakeoverClaim, error)) (result core.LifecycleResult, err error) {
	if standby == nil || !standbyIDPattern.MatchString(standby.NativeID) || standby.Birth.PID <= 1 || standby.Birth.StartTicks == 0 {
		return result, &StartupError{cause: errNativeBinding, stage: "validation", cleanupComplete: true}
	}
	driver, supported := f.driver.(fcStandbyDriver)
	n := f.w.resources
	run := fcRun{PID: int(standby.Birth.PID), StartTicks: standby.Birth.StartTicks}
	stage := "validation"
	var span phasetrace.Span
	phase := func(name string) {
		span.End()
		span = phasetrace.StartFromContext(ctx, phasetrace.CategoryCreate, name)
	}
	var claim *TakeoverClaim
	var attempted, resumed, rejected, finishing bool
	defer func() {
		span.End()
		if err == nil {
			return
		}
		result = core.LifecycleResult{}
		cleanup, stop := f.w.operation(context.WithoutCancel(ctx))
		defer stop()
		var complete, uncertain bool
		owned := claim != nil
		if claim != nil {
			var settleErr error
			if finishing {
				settleErr = err
			} else {
				settleErr = claim.Finish(true, false)
				err = errors.Join(err, settleErr)
			}
			if settleErr != nil && !IsIndeterminateCustody(settleErr) {
				// A retryable settlement can still own the exclusion token,
				// so the removal guard below could never publish this fence.
				n.mu.Lock()
				excluded := n.claims[i.ID] == claim.lease
				if excluded {
					n.fenceCustodyLocked(i.ID, 0, 0)
					n.publishCapacityLocked()
				}
				n.mu.Unlock()
				if excluded {
					err = errors.Join(err, n.markNativeCustodyUnknown(i.ID, settleErr))
				}
			}
			state := n.nativeFor(i.ID).State
			if state != nativeClaimed {
				state = nativeClaiming
			}
			retireErr := f.retireStandby(cleanup, i, *standby, run, state, resumed, settleErr)
			complete, uncertain = retireErr == nil, retireErr != nil
			err = errors.Join(err, retireErr)
			if complete && rejected {
				err = errors.Join(ErrStandbyRejected, err)
			}
		} else if errors.Is(err, ErrStandbyNotTransferred) {
			// The transfer authority proved rollback and settled retirement
			// while retaining custody under the anonymous ID.
			complete = true
		} else if n.nativeFor(standby.NativeID).State == nativeStandby {
			// The guarded retirement rechecks the anonymous owner and birth.
			// If transfer raced or its commit is unresolved it cannot succeed.
			retireErr := f.retireStandby(cleanup, core.Instance{ID: standby.NativeID}, *standby, run, nativeStandby, true, nil)
			complete, uncertain = retireErr == nil, retireErr != nil
			err = errors.Join(err, retireErr)
			if complete {
				err = errors.Join(ErrStandbyNotTransferred, err)
			}
		} else {
			// ClaimStandby may already have retired a run after a failed commit
			// ACK. Absence cannot distinguish committed transfer from rollback.
			owned = attempted
			complete = attempted && f.standbyAlreadyRetired(cleanup, driver, *standby)
			uncertain = !complete
		}
		err = &StartupError{cause: err, stage: stage, cleanupComplete: complete, nativeStarted: owned, indeterminateCustody: uncertain}
	}()

	tpl, registered := f.pinTemplate(i.TemplateID)
	defer f.releaseTemplate(tpl.cache)
	mode, err := f.instanceBootMode(i, tpl, registered)
	if err != nil {
		return result, err
	}
	drives, _ := ctx.Value(fcVolumeDrivesKey{}).([]FCVolumeDrive)
	q := EffectiveQoS(ctx)
	if !supported || i.TemplateID != standby.TemplateID || mode != BootModeSnapshotRestore || !f.standbyTemplateReady(tpl, standby.TemplateIdentity) ||
		i.StorageMode != "none" || !s.Empty() || !f.AirGappedEligible(i) || len(drives) != 0 || len(sharedDirMounts(ctx)) != 0 ||
		VolumeMountModeFromContext(ctx) == MountRequireExisting || q.NetworkConnLimit != nil {
		return result, errors.New("instance is ineligible for standby activation")
	}
	if err = validateInstanceStorage(i, s); err != nil {
		return result, err
	}
	network, err := f.readNetwork(standby.NativeID)
	if err != nil || !network.Vsock || network.Index != standby.Slot {
		return result, errors.Join(errNativeBinding, err)
	}
	origin, err := f.readVMOriginByNativeID(standby.NativeID)
	if err != nil || !origin.DetachedBacking || origin.SourceSnapshotID != "" ||
		origin.fcSnapshotBase != fcTemplateSnapshotBase(filepath.Base(tpl.cacheDir), tpl.manifest) {
		return result, errors.Join(errNativeBinding, err)
	}
	stage = "node resources"
	phase("resources")
	attempted = true
	claim, err = transfer(ctx, standby.NativeID, i.ID, standby.Geometry, standby.Birth)
	if err != nil {
		return result, err
	}
	stage = "native restore"
	phase("vmm_restore")
	f.diagnostics.forget(i.ID)
	err = driver.ClaimStandby(ctx, standby.NativeID, standby.Slot, firecracker.RunIdentity(run), firecracker.ClaimConfiguration{DriveRateLimit: q.DriveRateLimit})
	if err != nil {
		rejected = firecracker.ClaimRejected(err)
		return result, err
	}
	resumed = true
	result, err = f.bootstrapVM(ctx, i, s, tpl, network, fcVMBootstrap{
		mark: func(next string) { stage = firecrackerStartupStage(stage, next) }, phase: phase,
	})
	if err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	finishing = true
	err = claim.Finish(true, true)
	return result, err
}

// RetireStandby destroys and settles an anonymous, unpublished or evicted
// standby. A stale descriptor cannot remove a transferred VM.
func (f *Firecracker) RetireStandby(ctx context.Context, standby *Standby) error {
	if standby == nil || !standbyIDPattern.MatchString(standby.NativeID) || standby.Birth.PID <= 1 || standby.Birth.StartTicks == 0 {
		return errNativeBinding
	}
	return f.retireStandby(ctx, core.Instance{ID: standby.NativeID}, *standby,
		fcRun{PID: int(standby.Birth.PID), StartTicks: standby.Birth.StartTicks}, nativeStandby, true, nil)
}

// retireStandby holds resident exclusion from the owner and birth checks to
// settlement. Only a verified live birth can be stopped; ambiguous resume
// failures cannot authorize a live stop at all.
func (f *Firecracker) retireStandby(ctx context.Context, i core.Instance, standby Standby, run fcRun, state string, stopIfLive bool, settleErr error) (err error) {
	n, home := f.w.resources, f.w.config.Home
	driver, ok := f.driver.(fcStandbyDriver)
	if !ok {
		return errIndeterminateCustody
	}
	if err := n.beginResidentRemoval(i.ID, home, true); err != nil {
		return errors.Join(errIndeterminateCustody, err)
	}
	defer n.endResidentRemoval(i.ID)
	o := n.nativeFor(i.ID)
	if o.NativeID != standby.NativeID || o.sid() != i.ID || o.Home != home || o.State != state || o.VCPUs != standby.Geometry.VCPUs {
		return errIndeterminateCustody
	}
	// Exclusion and the still-current owner authenticate a fence even if the
	// ledger read itself fails. A positive birth/owner mismatch, by contrast,
	// does not permit fencing a different receipt or a replacement run.
	fence := true
	defer func() {
		if err != nil && fence {
			err = errors.Join(errIndeterminateCustody, err, n.markNativeCustodyUnknown(i.ID, err))
		}
	}()
	r, err := n.recoveryResident(ctx, o)
	if err != nil {
		fence = !errors.Is(err, errResidentOwner)
		return errors.Join(errIndeterminateCustody, err)
	}
	if !r.found || r.birth != standby.Birth {
		// A takeover in progress has already authenticated this logical
		// owner and no rewind can legitimately have replaced its birth.
		fence = !r.found || state == nativeClaiming
		return errIndeterminateCustody
	}
	if settleErr != nil {
		return settleErr
	}
	network, err := f.readNetwork(i.ID)
	if standby.Slot == 0 {
		if !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errNativeBinding, err)
		}
		if err := f.proveNoVMResidue(i.ID); err != nil {
			return err
		}
	} else if err != nil || !network.Vsock || network.Index != standby.Slot {
		return errors.Join(errNativeBinding, err)
	}
	if err := f.reserveNetworkRetirement(standby.NativeID, standby.Slot); err != nil {
		return err
	}
	st, err := driver.Status(ctx, standby.NativeID)
	if err != nil {
		return err
	}
	if run == (fcRun{}) {
		if st != (firecracker.Status{}) {
			return errNativeBinding
		}
	} else {
		if run.PID <= 1 || run.StartTicks == 0 || st.Slot != standby.Slot || !st.AirGapped || st.UFFD ||
			st.Pager != (firecracker.RunIdentity{}) || fcRun(st.Run) != run {
			return errNativeBinding
		}
		if st.Alive && !stopIfLive {
			return errIndeterminateCustody
		}
	}
	if err = n.beginNativeRetirement(ctx, i.ID, home); err != nil {
		return err
	}
	if st.Alive {
		// The helper checks the native ID and slot under its slot lock.
		// Keep both that slot and the local exclusion through verification
		// of the stopped birth, then clean with exact birth flags.
		if err = driver.StopForRewind(ctx, standby.NativeID, standby.Slot); err != nil {
			return err
		}
		stopped, statusErr := driver.Status(ctx, standby.NativeID)
		st.Alive = false
		if statusErr != nil || stopped != st {
			return errors.Join(errNativeBinding, statusErr)
		}
	}
	return f.teardownVM(ctx, i, standby.NativeID, nil, &st)
}

func (f *Firecracker) standbyAlreadyRetired(ctx context.Context, driver fcStandbyDriver, standby Standby) bool {
	if f.w.resources.nativeFor(standby.NativeID).NativeID != "" || f.proveNoVMResidue(standby.NativeID) != nil ||
		acceptedRunState(standby.Birth) != "run-ended" {
		return false
	}
	_, tracked, err := f.w.resources.residentIdentityContext(ctx, standby.NativeID, f.w.config.Home)
	if err != nil || tracked {
		return false
	}
	st, err := driver.Status(ctx, standby.NativeID)
	return err == nil && st == (firecracker.Status{})
}
