package worker

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/fctemplate"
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
	preparedBy                             *Firecracker
	retireFill                             *StartupClaim
}

var (
	// ErrStandbyNotTransferred records proven pre-transfer retirement.
	ErrStandbyNotTransferred = errors.New("standby retired before transfer")
	// ErrStandbyRejected records verified pre-resume rejection and complete retirement.
	ErrStandbyRejected = errors.New("standby rejected before resume and retired")
	// ErrStandbyRetirementRetry leaves the exact anonymous standby reserved.
	// Retirement must re-prove it before any mutation.
	ErrStandbyRetirementRetry = errors.New("standby retirement needs reproof")
	errStandbyTemplate        = errors.New("standby requires a resident file-backed template")
)

type fcStandbyDriver interface {
	fcCustodyDriver
	fcDeadSlotCleaner
	fcRewindStopper
	PrepareStandby(context.Context, context.Context, string, fcSnapshot, string, fcNetwork, RuntimeCPUPlacement) (fcRun, error)
	ClaimStandbyNetwork(context.Context, string, int, firecracker.RunIdentity, firecracker.NetworkPlan) (firecracker.NetworkResult, error)
	ClaimStandby(context.Context, string, int, firecracker.RunIdentity, firecracker.ClaimConfiguration) error
	DownDeadNetwork(context.Context, string, int, firecracker.RunIdentity) error
}

// NetworkStandbyEligible reports whether the captured policy and port mappings
// can use a networked standby. Request and node eligibility are checked separately.
func NetworkStandbyEligible(i core.Instance) bool {
	if i.Egress.HasBroker() || i.Egress.HasCredentialRoutes() || len(i.Egress.BrokerHosts) != 0 {
		return false
	}
	for _, port := range i.Ports {
		if port.HostPort != 0 {
			return false
		}
	}
	return true
}

// StandbyTemplate checks local availability and returns only standby geometry
// for the admitted manifest identity. Preparation validates the pinned files.
func (f *Firecracker) StandbyTemplate(templateID, identity string) (TemplateMetadata, bool) {
	tpl, registered := f.registeredTemplate(templateID)
	if !registered && len(f.w.config.Templates) == 0 {
		tpl = fcValidatedTemplate{cacheDir: f.template, identity: f.validatedIdentity, manifest: f.validatedTemplate}
	}
	if !f.standbyTemplateReady(tpl, identity) {
		return TemplateMetadata{}, false
	}
	m := tpl.manifest
	return TemplateMetadata{ID: tpl.id, ManifestSHA256: tpl.identity,
		Manifest: fctemplate.Manifest{VCPUs: m.VCPUs, MemMiB: m.MemMiB, DiskSizeMB: m.DiskSizeMB, Vsock: m.Vsock}}, true
}

func (f *Firecracker) standbyTemplateReady(tpl fcValidatedTemplate, identity string) bool {
	if tpl.identity != identity || tpl.loadFailed || tpl.manifest.BaseImageSHA256 != "" && f.BaseStore == nil ||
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

// StandbySpawnACK keeps the original operation deadline, but not cancellation
// from preemption or graceful shutdown. Only a dispatched spawn uses it.
func (c Config) StandbySpawnACK(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(time.Duration(c.OperationTimeoutSeconds) * time.Second)
	if original, ok := ctx.Deadline(); ok && original.Before(deadline) {
		deadline = original
	}
	return context.WithDeadline(context.Background(), deadline)
}

// PrepareStandby reserves and loads a fresh VM without entering the guest.
// A descriptor returned with ErrStandbyRetirementRetry is for retirement only.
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
	if err := validateTemplateArtifacts(ctx, tpl.cacheDir, tpl.manifest); err != nil {
		return nil, err
	}
	n, m := f.w.resources, tpl.manifest
	verified, err := verifyFCRootfs(tpl.cacheDir, m.DiskSizeMB, n)
	if err != nil {
		return nil, err
	}
	standby := Standby{NativeID: nativeID, TemplateID: templateID, TemplateIdentity: identity, preparedBy: f,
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
		settleErr := err
		if !finishing {
			settleErr = claim.Finish(entered, false)
			err = errors.Join(err, settleErr)
		}
		if settleErr != nil {
			n.mu.Lock()
			reprovable := (claim.retryFinish || claim.finishSettled) && !n.nativeCustodyFencedLocked(nativeID)
			n.mu.Unlock()
			unproven = unproven || IsIndeterminateCustody(err) || errors.Is(settleErr, errLedgerCommitUnproven) || !reprovable ||
				run != (fcRun{}) && standby.Birth == (RunIdentity{}) || finishing && !isRetryableLedgerError(settleErr)
			if !unproven {
				standby.retireFill = claim
				result = &standby
				err = errors.Join(ErrStandbyRetirementRetry, err)
			} else if finishing && !IsIndeterminateCustody(err) {
				err = errors.Join(err, n.markNativeCustodyUnknown(nativeID, err))
			}
		}
		if result == nil && entered && !unproven && !IsIndeterminateCustody(err) {
			standby.retireFill = claim
			cleanup, cancel := f.w.operation(context.WithoutCancel(ctx))
			retireErr := f.retireStandby(cleanup, i, standby, run, nativeFilling, true, nil)
			cancel()
			if errors.Is(retireErr, ErrStandbyRetirementRetry) {
				result = &standby
			} else {
				unproven = retireErr != nil
			}
			err = errors.Join(err, retireErr)
		}
		unproven = unproven || IsIndeterminateCustody(err)
		err = &StartupError{cause: err, stage: stage, cleanupComplete: !unproven && result == nil, nativeStarted: entered, indeterminateCustody: unproven}
	}()

	// Fail before mutation if this ID already has local or helper custody.
	if err = f.proveNoVMResidue(nativeID); err != nil {
		return nil, err
	}
	st, statusErr := driver.Status(ctx, nativeID)
	if statusErr != nil {
		return nil, statusErr
	}
	if st != (firecracker.Status{}) {
		return nil, errIndeterminateCustody
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = claim.beginNative(!m.Vsock); err != nil {
		return nil, err
	}
	entered = true
	var network fcNetwork
	// Anonymous preparation must not evict another standby to acquire a slot.
	network, err = f.reserveSlot(nativeID, fcNetwork{Vsock: m.Vsock, BaseImageSHA256: m.BaseImageSHA256, RootfsInit: &m.Init})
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
	}
	if network.Vsock {
		input.Vsock = &firecracker.VsockConfig{GuestCID: firecracker.VsockMinGuestCID, UDSPath: firecracker.JailVsockSock}
	} else {
		stage = "network"
		helperCtx, helper := f.w.config.HelperContext(ctx), f.w.config.Helper
		plan, planErr := firecracker.PrepareNetwork(helperCtx, helper, nativeID, network.Index,
			firecracker.NetworkRequest{Request: egress.Request{Native: &egress.Selection{Mode: egress.Deny}}})
		if planErr != nil {
			return nil, planErr
		}
		// Explicitly publish nothing, even if a caller carries a routing ceiling.
		plan.PublishedTCPRanges = []egress.PortRange{}
		applied, applyErr := firecracker.ApplyNetwork(helperCtx, helper, nativeID, network.Index, plan, nil)
		if applyErr != nil {
			return nil, applyErr
		}
		// The anonymous namespace has no tenant receipt or guest configuration.
		network.Namespace, network.TapName, network.GuestMAC = applied.Namespace, applied.Tap, applied.GuestMAC
		if err = f.writeNetwork(nativeID, network); err != nil {
			return nil, err
		}
		stage = "native restore"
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
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	ackCtx, cancelACK := f.w.config.StandbySpawnACK(ctx)
	run, err = driver.PrepareStandby(ctx, ackCtx, nativeID, input, disk, network, placement)
	cancelACK()
	if err != nil {
		unproven = firecracker.SpawnACKLost(err)
		if unproven || run == (fcRun{}) {
			return nil, err
		}
	}
	// A failed paused load can still return a live spawn receipt. Register
	// it before cleanup so a subsequent slot stop needs the same birth proof.
	uid, uidErr := processUID(run.PID)
	_, registrationUnproven, registerErr := f.registerVMRun(claim, standby.Slot, run, uid, uidErr)
	unproven = registrationUnproven
	if registerErr != nil {
		return nil, errors.Join(err, registerErr)
	}
	standby.Birth = RunIdentity{PID: uint32(run.PID), StartTicks: run.StartTicks, UID: uid}
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	finishing = true
	if err = claim.Finish(true, true); err != nil {
		return nil, err
	}
	return &standby, nil
}

// ProvisionStandby consumes the pool's startup grant without starting a second VMM.
func (f *Firecracker) ProvisionStandby(ctx context.Context, i core.Instance, s core.Storage, standby *Standby, reservation *StandbyReservation) (core.LifecycleResult, error) {
	return f.provisionStandby(ctx, i, s, standby, reservation, (*sql.Tx).Commit)
}

func (f *Firecracker) provisionStandby(ctx context.Context, i core.Instance, s core.Storage, standby *Standby, reservation *StandbyReservation, commit func(*sql.Tx) error) (result core.LifecycleResult, err error) {
	mismatch := false
	if reservation != nil {
		// Only the original engine and receipt may retire a bad handoff.
		mismatch = standby == nil || *standby != reservation.standby || reservation.to.LogicalSID != i.ID ||
			reservation.lease.node != f.w.resources || reservation.from.Home != f.w.config.Home ||
			reservation.standby.preparedBy != nil && reservation.standby.preparedBy != f
		standby = &reservation.standby
	} else if standby == nil || standby.retireFill != nil || !standbyIDPattern.MatchString(standby.NativeID) || standby.Birth.PID <= 1 || standby.Birth.StartTicks == 0 {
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
	var attempted, claimResumeDispatched, claimNotDispatched, resumed, rejected, finishing, ready bool
	defer func() {
		span.End()
		if ready {
			return
		}
		if err == nil {
			// Unwinding a panic is not a successful activation. Only a
			// refunded, unfenced source can still undergo ordinary retirement.
			err = errIndeterminateCustody
			if claim == nil && n.OwnsAnonymousStandby(standby.NativeID) && !n.NativeCustodyUnknown(standby.NativeID) {
				attempted = false
			}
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
			stopIfLive := !claimResumeDispatched || claimNotDispatched || resumed
			retireErr := f.retireStandby(cleanup, i, *standby, run, state, stopIfLive, settleErr)
			complete, uncertain = retireErr == nil, retireErr != nil
			err = errors.Join(err, retireErr)
			if complete && rejected {
				err = errors.Join(ErrStandbyRejected, err)
			}
		} else {
			disposition := transferNotAttempted
			if attempted {
				disposition = transferUnresolved
				if failure, ok := errors.AsType[*standbyTransferFailure](err); ok {
					disposition = failure.disposition
				}
			}
			switch disposition {
			case transferNotAttempted:
				if !attempted && reservation != nil {
					// Retirement must acquire the source's removal guard.
					reservation.Release()
				}
				// Logical custody never changed, even if guarded reproof
				// must retry or fence the anonymous birth.
				complete = true
				owner := f
				if reservation != nil && reservation.standby.preparedBy != nil {
					owner = reservation.standby.preparedBy
				}
				retireErr := owner.RetireStandby(cleanup, standby)
				if retireErr == nil {
					err = errors.Join(ErrStandbyNotTransferred, err)
				} else {
					err = errors.Join(err, retireErr)
				}
			case transferRolledBack:
				complete = true // Only the anonymous ID can need retirement.
			case transferRemoved:
				owned, complete = true, true
			case transferUnresolved:
				owned, uncertain = true, true
			}
		}
		err = &StartupError{cause: err, stage: stage, cleanupComplete: complete, nativeStarted: owned, indeterminateCustody: uncertain}
	}()

	if mismatch {
		return result, errNativeBinding
	}
	tpl, registered := f.pinTemplate(i.TemplateID)
	defer f.releaseTemplate(tpl.cache)
	mode, err := f.instanceBootMode(i, tpl, registered)
	if err != nil {
		return result, err
	}
	drives, _ := ctx.Value(fcVolumeDrivesKey{}).([]FCVolumeDrive)
	q := EffectiveQoS(ctx)
	if !supported || i.TemplateID != standby.TemplateID || mode != BootModeSnapshotRestore || !f.standbyTemplateReady(tpl, standby.TemplateIdentity) ||
		i.StorageMode != "none" || !s.Empty() || len(drives) != 0 || len(sharedDirMounts(ctx)) != 0 ||
		VolumeMountModeFromContext(ctx) == MountRequireExisting ||
		tpl.manifest.Vsock && (!f.AirGappedEligible(i) || q.NetworkConnLimit != nil) ||
		!tpl.manifest.Vsock && (!NetworkStandbyEligible(i) || f.auditAttach == nil) {
		return result, errors.New("instance is ineligible for standby activation")
	}
	if err = validateInstanceStorage(i, s); err != nil {
		return result, err
	}
	network, err := f.readNetwork(standby.NativeID)
	if err != nil || network.Vsock != tpl.manifest.Vsock || network.Index != standby.Slot {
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
	claim, err = f.claimStandby(ctx, standby.NativeID, i.ID, standby.Geometry, standby.Birth, reservation, commit)
	if err != nil {
		return result, err
	}
	f.takeNetworkPlan(i.ID)
	config := firecracker.ClaimConfiguration{DriveRateLimit: q.DriveRateLimit}
	if !network.Vsock {
		stage = "network"
		phase("network")
		ports, ranges := f.publishedTCPRangesForPolicy(i.Ports, PublishedTCPRangesFromContext(ctx))
		applied, claimErr := driver.ClaimStandbyNetwork(ctx, standby.NativeID, standby.Slot, firecracker.RunIdentity(run), firecracker.NetworkPlan{
			Policy: i.Egress, PublishedTCP: ports, PublishedTCPRanges: ranges, RequestedConnLimit: q.NetworkConnLimit,
		})
		if claimErr != nil {
			rejected = firecracker.ClaimRejected(claimErr)
			return result, claimErr
		}
		network.Receipt, network.Guest = applied.Receipt, applied.Guest
		if err = f.writeNetwork(i.ID, network); err != nil {
			return result, err
		}
		if err = f.auditAttach(ctx, f.w.config.Helper, i.ID, network.Index, network.Receipt); err != nil {
			return result, err
		}
		config.NetworkRateLimit, config.ExpectedReceipt = q.NetworkRateLimit, &network.Receipt
	}
	stage = "native restore"
	phase("vmm_restore")
	f.diagnostics.forget(i.ID)
	claimResumeDispatched = true
	err = driver.ClaimStandby(ctx, standby.NativeID, standby.Slot, firecracker.RunIdentity(run), config)
	if err != nil {
		rejected = firecracker.ClaimRejected(err)
		claimNotDispatched = firecracker.ClaimNotDispatched(err)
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
	ready = err == nil
	return result, err
}

// RetireStandby destroys and settles an anonymous, unpublished or evicted
// standby. A stale descriptor cannot remove a transferred VM.
func (f *Firecracker) RetireStandby(ctx context.Context, standby *Standby) error {
	if standby == nil || !standbyIDPattern.MatchString(standby.NativeID) {
		return errNativeBinding
	}
	state := nativeStandby
	if claim := standby.retireFill; claim != nil {
		n := f.w.resources
		if claim.node != n || claim.sid != standby.NativeID {
			return errNativeBinding
		}
		n.mu.Lock()
		owner := claim.native.Home
		pending := n.claims[standby.NativeID] == claim && claim.retryFinish
		settled, entered := claim.finishSettled, claim.nativeIntent
		n.mu.Unlock()
		if owner != f.w.config.Home {
			return errNativeBinding
		}
		if pending {
			return ErrStandbyRetirementRetry
		}
		if !settled {
			return errIndeterminateCustody
		}
		if !entered {
			return nil // The reservation was refunded without native intent.
		}
		state = nativeFilling
	} else if standby.Birth.PID <= 1 || standby.Birth.StartTicks == 0 {
		return errNativeBinding
	}
	return f.retireStandby(ctx, core.Instance{ID: standby.NativeID}, *standby,
		fcRun{PID: int(standby.Birth.PID), StartTicks: standby.Birth.StartTicks}, state, true, nil)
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
	if o.NativeID != standby.NativeID || o.sid() != i.ID || o.Home != home ||
		o.State != state && (o.State != nativeRetiring || o.LogicalSID != "") || o.VCPUs != standby.Geometry.VCPUs {
		return errIndeterminateCustody
	}
	// Only an anonymous birth or an authenticated fill without a spawn
	// receipt can be returned for reproof; logical custody cannot be replayed.
	retry := func(cause error) error {
		if o.LogicalSID == "" && (standby.Birth.PID > 1 || standby.retireFill != nil && run == (fcRun{})) &&
			!IsIndeterminateCustody(cause) && !errors.Is(cause, errLedgerCommitUnproven) {
			// The durable state may still be nativeStandby. Block direct
			// takeover before releasing the resident removal guard.
			n.mu.Lock()
			n.markStandbyRetirementOnlyLocked(i.ID)
			n.mu.Unlock()
			return fmt.Errorf("%w: %w", ErrStandbyRetirementRetry, cause)
		}
		return cause
	}
	fence, newNetRetirement := true, false
	defer func() {
		if errors.Is(err, ErrStandbyRetirementRetry) {
			if newNetRetirement {
				// Keep the original live slot/index reservation intact.
				f.netMu.Lock()
				delete(f.retiringNet, standby.NativeID)
				f.netMu.Unlock()
			}
		} else if err != nil && fence {
			err = errors.Join(errIndeterminateCustody, err, n.markNativeCustodyUnknown(i.ID, err))
		}
	}()
	r, err := n.recoveryResident(ctx, o)
	if err != nil {
		if errors.Is(err, errResidentOwner) {
			fence = false // Do not fence a different owner.
			return errors.Join(errIndeterminateCustody, err)
		}
		return retry(err)
	}
	if !r.found || r.birth != standby.Birth {
		// A stale descriptor does not authorize fencing a replacement birth.
		fence = !r.found || o.LogicalSID != ""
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
	} else if err != nil || network.Index != standby.Slot {
		if standbyNetworkReadFailure(err) {
			return retry(err)
		}
		return errors.Join(errNativeBinding, err)
	}
	st, err := driver.Status(ctx, standby.NativeID)
	if err != nil {
		return retry(err)
	}
	exactSlot := st.Slot != 0 && st.Slot == standby.Slot && st.AirGapped == network.Vsock && !st.UFFD && st.Pager == (firecracker.RunIdentity{})
	if run == (fcRun{}) {
		// Failed spawn can leave a stopped birth before the node received
		// its receipt. The helper must clean that exact dead slot, not kill it.
		if st != (firecracker.Status{}) && (st.Alive || !exactSlot) {
			return errNativeBinding
		}
	} else {
		if run.PID <= 1 || run.StartTicks == 0 || !exactSlot || fcRun(st.Run) != run {
			return errNativeBinding
		}
		if st.Alive && (!stopIfLive || r.birth.PID == 0) {
			return errIndeterminateCustody
		}
		if r.birth.PID != 0 {
			verified, proofErr := f.verifiedAliasStatus(ctx, o, r, st)
			if proofErr != nil {
				return retry(proofErr)
			}
			if !verified {
				return errNativeBinding
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return retry(err)
	}
	f.netMu.RLock()
	reserved := f.retiringNet[standby.NativeID] != 0
	f.netMu.RUnlock()
	if err := f.reserveNetworkRetirement(standby.NativeID, standby.Slot); err != nil {
		if pathErr, ok := errors.AsType[*os.PathError](err); ok && standbyNetworkReadFailure(pathErr) {
			// The reservation failed while reading the slot index, before
			// changing it. A conflicting owner is not a read failure.
			return retry(pathErr)
		}
		return err
	}
	newNetRetirement = !reserved
	if err := ctx.Err(); err != nil {
		return retry(err)
	}
	if err = n.beginNativeRetirement(ctx, i.ID, home); err != nil {
		if retryableRetirementTransition(err) {
			// The ledger proved the disposition without authorizing native
			// effects. Reauthenticate, including if it is now nativeRetiring.
			return retry(err)
		}
		return err
	}
	if st.Alive {
		// The helper checks the native ID and slot under its slot lock.
		// Keep both that slot and the local exclusion through verification
		// of the stopped birth, then clean with exact birth flags.
		if err = f.dispatchVMRemoval(i.ID, func() error {
			return driver.StopForRewind(ctx, standby.NativeID, standby.Slot)
		}); err != nil {
			return err
		}
		stopped, statusErr := driver.Status(ctx, standby.NativeID)
		st.Alive = false
		if statusErr != nil || stopped != st {
			return errors.Join(errNativeBinding, statusErr)
		}
		if r.birth.PID != 0 {
			verified, proofErr := f.verifiedStoppedAlias(o, r, stopped)
			if proofErr != nil || !verified {
				return errors.Join(errNativeBinding, proofErr)
			}
		}
	}
	return f.teardownVM(ctx, i, standby.NativeID, nil, &st)
}

// A missing or malformed ownership record is a contradiction, not an
// observation to retry. System read failures do not establish either result.
func standbyNetworkReadFailure(err error) bool {
	_, pathErr := errors.AsType[*os.PathError](err)
	return pathErr && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ELOOP) && !errors.Is(err, syscall.ENOTDIR)
}
