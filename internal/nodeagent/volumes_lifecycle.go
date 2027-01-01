package nodeagent

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

const (
	VolumeCatalogController  = "controller"
	VolumeCatalogLocalSQLite = "local-sqlite"
	VolumeCatalogPostgres    = "postgres"
)

type VolumeNodeConfig struct {
	Backend           string `json:"backend,omitempty"`
	CatalogMode       string `json:"catalogMode,omitempty"`
	PostgresDSNFile   string `json:"postgresDsnFile,omitempty"`
	PostgresSchema    string `json:"postgresSchema,omitempty"`
	PostgresTLSPolicy string `json:"postgresTlsPolicy,omitempty"`
	MaxTotalBytes     int64  `json:"maxTotalBytes,omitempty"`
	ObjectPrefix      string `json:"objectPrefix,omitempty"`
	// ObjectSweep is for an exclusive object prefix with a node-owned SQLite catalog.
	ObjectSweep bool `json:"objectSweep,omitempty"`
	// Manager is a caller-owned catalog and driver for embedded operation.
	Manager *volumes.Manager `json:"-"`
	// Store and ObjectClient are caller-owned alternatives to node-local storage.
	Store        volumes.Store        `json:"-"`
	ObjectClient volumes.ObjectClient `json:"-"`
}

type LiveVolumeAttachRequest struct {
	SandboxID string `json:"sandboxID"`
	VolumeID  string `json:"volumeID"`
	MountPath string `json:"mountPath,omitempty"`
	ReadOnly  bool   `json:"readOnly,omitempty"`
}

type LiveVolumeDetachRequest struct {
	SandboxID string `json:"sandboxID"`
	VolumeID  string `json:"volumeID"`
}

// SandboxVolumeAttachment deliberately excludes the staged path and lease authority.
type SandboxVolumeAttachment struct {
	VolumeID  string `json:"volumeID"`
	MountPath string `json:"mountPath"`
	ReadOnly  bool   `json:"readOnly"`
	Slot      int    `json:"slot"`
}

type LiveVolumeService interface {
	AttachSandboxVolume(context.Context, LiveVolumeAttachRequest) (SandboxVolumeAttachment, error)
	DetachSandboxVolume(context.Context, LiveVolumeDetachRequest) error
	ListSandboxVolumes(context.Context, string) ([]SandboxVolumeAttachment, error)
}

var ErrLiveVolumesUnsupported = errors.New("live sandbox volumes unsupported")

type liveVolumeEngine interface {
	SupportsLiveVolumeAttach(string) (int, bool)
	AttachLiveVolume(context.Context, core.Instance, worker.FCVolumeDrive) error
	DetachLiveVolume(context.Context, core.Instance, worker.FCVolumeDrive) error
}

type volumeBinding struct {
	volumes.Attachment
	staged             *volumes.StagedVolume
	stageID            string // Nonempty only for a claimed physical staging directory.
	pending, committed volumes.ObjectManifestRef
	slot               int
	detached           bool // Host I/O has stopped; only publication/lease cleanup remains.
	abort              bool
	renewal            volumeRenewal
}

func (b *volumeBinding) attachment() SandboxVolumeAttachment {
	return SandboxVolumeAttachment{VolumeID: b.VolumeID, MountPath: b.MountPath, ReadOnly: b.ReadOnly, Slot: b.slot}
}

func (b *volumeBinding) drive() worker.FCVolumeDrive {
	return worker.FCVolumeDrive{
		VolumeID: b.VolumeID, MountPath: b.MountPath, ReadOnly: b.ReadOnly, Slot: b.slot,
		HostPath: b.staged.HostPath, SizeBytes: b.staged.SizeBytes, FenceToken: b.FenceToken,
	}
}

type sandboxVolumes struct {
	manager        *volumes.Manager // Keep the original lease authority across setter calls.
	bindings       []volumeBinding
	cleanupPending bool // Slots or staging quota still need cleanup after releasing leases.
	removePrepared bool // Only a same-process retry can rely on a stable pre-kill phase.
}

// Resolve the authority independently of the image backend. In particular, a
// missing DSN on an object node must not create a new empty local catalog.
func resolveVolumeCatalogMode(cfg VolumeNodeConfig, local bool) (backend, mode string, err error) {
	backend, mode = cmp.Or(cfg.Backend, "local"), cfg.CatalogMode
	if cfg.Backend == "" && cfg.ObjectClient != nil {
		backend = "object"
	}
	if backend != "local" && backend != "object" {
		return "", "", fmt.Errorf("unknown volume backend %q", backend)
	}
	if backend == "local" && cfg.ObjectClient != nil {
		return "", "", errors.New("local volume backend cannot use an object client")
	}
	if cfg.ObjectSweep && (!local || cfg.Manager != nil || cfg.Store != nil || mode != VolumeCatalogLocalSQLite || backend != "object") {
		return "", "", errors.New("node object sweep requires a node-owned catalog; configure it on the controller for shared volumes")
	}
	if mode == VolumeCatalogController {
		if _, broker := cfg.Store.(volumes.ObjectBroker); cfg.Manager != nil || cfg.Store != nil && !broker {
			return "", "", errors.New("controller volume catalog requires brokered head publication")
		}
	} else if cfg.Manager != nil || cfg.Store != nil {
		return backend, mode, nil
	}
	if backend == "local" && cfg.PostgresDSNFile != "" {
		return "", "", errors.New(`postgres volume catalog requires backend "object"`)
	}
	if mode == "" {
		switch {
		case backend == "local":
			mode = VolumeCatalogLocalSQLite
		case cfg.PostgresDSNFile != "":
			mode = VolumeCatalogPostgres
		case !local:
			mode = VolumeCatalogController
		default:
			return "", "", errors.New("local object volume backend requires explicit catalogMode")
		}
	}
	switch mode {
	case VolumeCatalogController:
		if backend != "object" || local || cfg.PostgresDSNFile != "" {
			return "", "", errors.New("controller volume catalog requires a remote object node without postgresDsnFile")
		}
	case VolumeCatalogLocalSQLite:
		if cfg.PostgresDSNFile != "" {
			return "", "", errors.New("local-sqlite volume catalog forbids postgresDsnFile")
		}
	case VolumeCatalogPostgres:
		if backend != "object" || cfg.PostgresDSNFile == "" {
			return "", "", errors.New("postgres volume catalog requires object backend and postgresDsnFile")
		}
	default:
		return "", "", fmt.Errorf("unknown volume catalogMode %q", mode)
	}
	return backend, mode, nil
}

func (a *Agent) openVolumeManager(ctx context.Context, cfg VolumeNodeConfig) error {
	backend, mode, err := resolveVolumeCatalogMode(cfg, a.local)
	if err != nil {
		return err
	}
	if cfg.Manager != nil {
		a.volumeMgr = cfg.Manager
		return nil
	}
	root := filepath.Join(a.cfg.StateDir, "volume-data")
	var driver volumes.Driver
	switch backend {
	case "local":
		driver, err = volumes.NewLocalDriver(volumes.LocalDriverConfig{RootDir: root, MaxTotalBytes: cfg.MaxTotalBytes})
	case "object":
		if err := protectedDir(root); err != nil {
			return err
		}
		client := cfg.ObjectClient
		if client == nil {
			st := a.checkpoints
			if st == nil && a.cfg.CheckpointStore != nil {
				st, err = checkpointstore.Open(*a.cfg.CheckpointStore)
				if err != nil {
					return err
				}
			}
			if st == nil {
				return errors.New("object volume backend requires checkpointStore")
			}
			rc, ok := st.RangeClient().(checkpointstore.MinIORangeObjectClient)
			if !ok {
				return errors.New("checkpointStore does not provide a MinIO client")
			}
			client, err = volumes.NewMinIOObjectClient(rc.Client, rc.Bucket)
			if err != nil {
				return err
			}
		}
		prefix := cfg.ObjectPrefix
		if prefix == "" && a.cfg.CheckpointStore != nil {
			prefix = path.Join(a.cfg.CheckpointStore.Prefix, "volume-store")
		}
		driver, err = volumes.NewObjectStoreDriver(volumes.ObjectStoreDriverConfig{
			Client: client, Prefix: prefix, ScratchDir: root,
		})
	}
	if err != nil {
		return err
	}
	catalog := cfg.Store
	if catalog == nil {
		switch mode {
		case VolumeCatalogController:
			catalog, err = newControllerVolumeStore(a)
		case VolumeCatalogPostgres:
			pg, defaultStatementTimeoutInjected, err := store.ReadPostgresConfigForMigration(cfg.PostgresDSNFile, cfg.PostgresTLSPolicy)
			if err != nil {
				return err
			}
			schema, err := store.NormalizeSchemaName(cfg.PostgresSchema)
			if err != nil {
				return err
			}
			pg.RuntimeParams["search_path"] = `"` + schema + `"`
			db := store.OpenRotatingDB(pg, cfg.PostgresDSNFile, cfg.PostgresTLSPolicy)
			store.ConfigurePostgresPool(db, 8, 2)
			catalog, err = volumes.OpenPostgresStore(ctx, db, defaultStatementTimeoutInjected)
			if err != nil {
				return err
			}
		case VolumeCatalogLocalSQLite:
			catalog, err = volumes.OpenSQLiteStore(ctx, filepath.Join(root, "volumes.sqlite"))
			a.ownsLocalVolumeCatalog = err == nil
		}
		if err != nil {
			return err
		}
		a.volumeStore = catalog
	}
	a.volumeMgr, err = volumes.NewManager(volumes.ManagerConfig{Store: catalog, Driver: driver, ObjectSweep: cfg.ObjectSweep})
	if err != nil && a.volumeStore != nil {
		a.volumeStore.Close()
		a.volumeStore = nil
	}
	return err
}

// SetVolumeManager installs a caller-owned manager for subsequent attachments.
func (a *Agent) SetVolumeManager(m *volumes.Manager) {
	a.mu.Lock()
	a.volumeMgr = m
	if a.infoEnvelope.current.Load() != nil {
		a.cacheInfoEnvelope()
	}
	a.mu.Unlock()
}

func ValidateVolumeMounts(specs []VolumeAttachmentRequest) ([]volumes.VolumeMountSpec, error) {
	var mounts [volumes.MaxVolumesPerSandbox]volumes.VolumeMountSpec
	if len(specs) > len(mounts) {
		return nil, volumes.ErrInvalidInput
	}
	for n, spec := range specs {
		mounts[n] = volumes.VolumeMountSpec{VolumeID: spec.VolumeID, MountPath: spec.MountPath, ReadOnly: spec.ReadOnly}
	}
	return volumes.ValidateVolumeMounts(mounts[:len(specs)])
}

// The catalog's insertion order describes legacy boot sets but cannot encode
// holes. Bind each slot to a specific lease in the node's private journal.
type volumePosition struct {
	Slot                    int    `json:"slot"`
	FenceToken              uint64 `json:"fenceToken"`
	Detached                bool   `json:"detached,omitempty"`
	Abort                   bool   `json:"abort,omitempty"`
	PendingManifestKey      string `json:"pendingManifestKey,omitempty"`
	PendingManifestSHA256   string `json:"pendingManifestSHA256,omitempty"`
	CommittedManifestKey    string `json:"committedManifestKey,omitempty"`
	CommittedManifestSHA256 string `json:"committedManifestSHA256,omitempty"`
	CommittedImageSHA256    string `json:"committedImageSHA256,omitempty"`
	CommittedSizeBytes      int64  `json:"committedSizeBytes,omitempty"`

	// Before ready the immutable pin is the adoption intent, not a completed
	// hibernation. All members of the intent advance in one journal write.
	Adopted            bool   `json:"adopted,omitempty"`
	DispatchAuthorized bool   `json:"dispatchAuthorized,omitempty"`
	MountPath          string `json:"mountPath,omitempty"`
	ReadOnly           bool   `json:"readOnly,omitempty"`
}

func (p volumePosition) committedRef() volumes.ObjectManifestRef {
	return volumes.ObjectManifestRef{ManifestKey: p.CommittedManifestKey, ManifestSHA256: p.CommittedManifestSHA256, ImageSHA256: p.CommittedImageSHA256, SizeBytes: p.CommittedSizeBytes}
}

func (p *volumePosition) setCommitted(ref volumes.ObjectManifestRef) {
	p.CommittedManifestKey, p.CommittedManifestSHA256 = ref.ManifestKey, ref.ManifestSHA256
	p.CommittedImageSHA256, p.CommittedSizeBytes = ref.ImageSHA256, ref.SizeBytes
}

func volumePositions(set *sandboxVolumes) map[string]volumePosition {
	positions := make(map[string]volumePosition, len(set.bindings))
	for _, b := range set.bindings {
		p := volumePosition{Slot: b.slot, FenceToken: b.FenceToken, Detached: b.detached, Abort: b.abort,
			PendingManifestKey: b.pending.ManifestKey, PendingManifestSHA256: b.pending.ManifestSHA256}
		p.setCommitted(b.committed)
		positions[b.VolumeID] = p
	}
	return positions
}

type slotJournal interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (a *Agent) saveVolumeSlots(ctx context.Context, id string, set *sandboxVolumes) error {
	return writeVolumePositions(ctx, a.journal.db, id, volumePositions(set))
}

func writeVolumePositions(ctx context.Context, db slotJournal, id string, positions map[string]volumePosition) error {
	key := "volume-slots:" + id
	if len(positions) == 0 {
		_, err := db.ExecContext(ctx, "DELETE FROM authority WHERE key=?", key)
		return err
	}
	data, err := json.Marshal(positions)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, "INSERT OR REPLACE INTO authority VALUES(?,?)", key, data)
	return err
}

func readVolumePositions(ctx context.Context, db slotJournal, id string) (map[string]volumePosition, error) {
	var data []byte
	err := db.QueryRowContext(ctx, "SELECT value FROM authority WHERE key=?", "volume-slots:"+id).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var positions map[string]volumePosition
	if strictPersisted(data, &positions) != nil || positions == nil || len(positions) > volumes.MaxVolumesPerSandbox {
		return nil, errors.New("invalid volume slot journal")
	}
	for _, p := range positions {
		if (p.PendingManifestKey != "" || p.PendingManifestSHA256 != "") &&
			(p.PendingManifestKey == "" || !validCheckpointDigest(p.PendingManifestSHA256) || p.CommittedManifestKey != "") ||
			p.committedRef() != (volumes.ObjectManifestRef{}) &&
				(p.CommittedManifestKey == "" || !validCheckpointDigest(p.CommittedManifestSHA256) || !validCheckpointDigest(p.CommittedImageSHA256) || p.CommittedSizeBytes <= 0) ||
			p.DispatchAuthorized && !p.Adopted {
			return nil, errors.New("invalid volume manifest journal")
		}
	}
	return positions, nil
}

func (a *Agent) recoverVolumeSlots(ctx context.Context, id string, set *sandboxVolumes) error {
	positions, err := readVolumePositions(ctx, a.journal.db, id)
	if err != nil {
		return err
	}
	var used [volumes.MaxVolumesPerSandbox]bool
	for n := range set.bindings {
		b := &set.bindings[n]
		p, ok := positions[b.VolumeID]
		if !ok || p.FenceToken != b.FenceToken {
			if p.Adopted || p.PendingManifestKey != "" || p.CommittedManifestKey != "" {
				return volumes.ErrStaleFenceToken
			}
			b.slot = -1
			if b.State == volumes.AttachmentStateAttaching {
				// No live intent: the crash preceded any guest I/O.
				b.detached, b.abort = true, true
			}
			continue
		}
		if p.Slot < 0 || p.Slot >= len(used) || used[p.Slot] {
			return errors.New("invalid recovered volume slot assignment")
		}
		// A crash between native attach and catalog confirmation is
		// ambiguous. Require a proven detach and never publish this stage.
		b.slot, b.detached, b.abort = p.Slot, p.Detached, p.Abort || b.State == volumes.AttachmentStateAttaching
		used[p.Slot] = true
		if p.Adopted {
			if p.MountPath != b.MountPath || p.ReadOnly != b.ReadOnly || p.Abort || p.Detached || b.State != volumes.AttachmentStateAttached && b.State != volumes.AttachmentStateSuspendedBound {
				return errors.New("invalid recovered volume adoption")
			}
		} else {
			b.pending = volumes.ObjectManifestRef{ManifestKey: p.PendingManifestKey, ManifestSHA256: p.PendingManifestSHA256}
			b.committed = p.committedRef()
		}
	}
	// Only legacy boot drives need dense slots. An interrupted reservation
	// with no live intent never occupied a guest drive.
	for n := range set.bindings {
		b := &set.bindings[n]
		if b.slot < 0 && !(b.detached && b.abort) {
			b.slot = slices.Index(used[:], false)
			if b.slot < 0 {
				return errors.New("too many recovered volumes")
			}
			used[b.slot] = true
		}
	}
	slices.SortFunc(set.bindings, func(a, b volumeBinding) int { return cmp.Compare(a.slot, b.slot) })
	return nil
}

// An abort alone is not proof of native detach. Keep ambiguous live mounts
// fenced until a verified detach or VM removal, even across restarts.
func (a *Agent) reclaimAbortedVolumes(ctx context.Context, id string, set *sandboxVolumes) error {
	reclaimed := false
	for n := range set.bindings {
		b := &set.bindings[n]
		if !b.detached || !b.abort {
			continue
		}
		if err := a.retryStartupVolumeCatalog(ctx, func(attempt context.Context) error {
			return a.releaseBinding(attempt, set, b, volumeRelease{abort: true}, nil)
		}); err != nil {
			return fmt.Errorf("abort recovered volume %s: %w", b.VolumeID, err)
		}
		reclaimed = true
	}
	if !reclaimed {
		return nil
	}
	if err := a.pruneReleasedVolumes(ctx, id, set); err != nil {
		return err
	}
	if len(set.bindings) == 0 {
		// Startup sweeps any remaining orphan images after recovering all leases.
		_ = a.removeVolumeStageDirs(ctx, id)
	}
	return nil
}

// Startup still owns the journal and no operation can create a stage yet.
// Even a hibernated sandbox can have a suspended lease with no local image.
func (a *Agent) noVolumeRecoveryState(ctx context.Context) bool {
	var retained bool
	err := a.journal.reader().QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM bindings WHERE kind='instance' AND phase NOT IN ('removed','cancelled'))
		OR EXISTS(SELECT 1 FROM authority WHERE key GLOB 'volume-slots:*' OR key GLOB 'volume-stage-owner:*')`).Scan(&retained)
	return err == nil && !retained && a.proveEmptyStagingDir(ctx, volumeStageDirectory) == nil
}

// recoverVolumes runs before serving or reconciling operations. The leases
// identify the exact staged files, including suspended and sparse bindings.
func (a *Agent) recoverVolumes(ctx context.Context, protected map[string]bool) error {
	manager := a.volumeMgr
	if manager == nil {
		return nil
	}
	var leases []volumes.Attachment
	err := a.retryStartupVolumeCatalog(ctx, func(attempt context.Context) error {
		var err error
		leases, err = manager.ListNodeAttachments(attempt, a.cfg.ID)
		return err
	})
	if err != nil {
		code, _ := volumeRenewalFailure(err)
		if cfg := a.cfg.Volumes; cfg != nil && cfg.CatalogMode == VolumeCatalogController &&
			!errors.Is(err, errControllerNodeFenced) && !a.selfFenced.Load() &&
			(code == "catalog_transient" || code == "renewal_timeout") && a.noVolumeRecoveryState(ctx) {
			slog.WarnContext(ctx, "volume controller unavailable; starting with no local volume state to recover",
				"nodeID", a.cfg.ID, "errorCode", code)
			return nil
		}
		return err
	}
	claims, err := a.volumeStageClaims(ctx)
	if err != nil {
		return err
	}
	stagedLeases := leases
	projected := false
	for n, lease := range leases {
		sid := lease.SandboxID
		if err := volumes.ValidateSandboxID(sid); err != nil {
			return err
		}
		stageID, err := claims.stageID(lease)
		if err != nil {
			return err
		}
		physical := cmp.Or(stageID, sid)
		if !a.volumeStageOwnedBy(sid, physical) || physical == sid && claims.byPhysical[sid].SandboxID != "" {
			return fmt.Errorf("recover volume stage for %s: %w", sid, volumes.ErrPreconditionFailed)
		}
		b := volumeBinding{Attachment: lease, stageID: stageID}
		if lease.State != volumes.AttachmentStateSuspendedBound {
			err = a.retryStartupVolumeCatalog(ctx, func(attempt context.Context) error {
				var err error
				b.staged, err = manager.RecoverStage(attempt, lease, a.volumeStageDir(physical))
				return err
			})
			if err != nil {
				return fmt.Errorf("recover volume %s for sandbox %s: %w", lease.VolumeID, lease.SandboxID, err)
			}
		}
		set, unlock := a.lockVolumes(lease.SandboxID)
		set.manager = manager
		set.bindings = append(set.bindings, b)
		unlock()
		if stageID != "" {
			if !projected {
				stagedLeases = slices.Clone(leases)
				projected = true
			}
			stagedLeases[n].SandboxID = physical // Filesystem inventory only; never passed to the catalog.
		}
	}

	// Renew now, not half a lease from now: time spent offline still counts.
	for id, entry := range a.volumeState.byID {
		set := &entry.set
		if err := a.recoverVolumeSlots(ctx, id, set); err != nil {
			return fmt.Errorf("recover volume slots for %s: %w", id, err)
		}
		if a.hasUnknownCustody(id) {
			// Recover custody, but do not publish or release any attachment
			// while native absence is still unknown. Retained leases continue
			// to renew once serving starts.
			entry.summary = set.summary()
			a.scheduleVolumeRenewal(id, set)
			continue
		}
		// Recover suspension pins here. Detached stages still have cleanup
		// custody, but only the retried detach/remove decides to publish or abort.
		for n := range set.bindings {
			if b := &set.bindings[n]; !b.detached && b.pending.ManifestKey != "" {
				if err := a.commitVolumeBinding(ctx, set, b); err != nil {
					return fmt.Errorf("recover volume commit %s: %w", b.VolumeID, err)
				}
			}
		}
		if err := a.reclaimAbortedVolumes(ctx, id, set); err != nil {
			return fmt.Errorf("reclaim aborted volumes for %s: %w", id, err)
		}
		if len(set.bindings) == 0 {
			delete(a.volumeState.byID, id)
			continue
		}
		entry.summary = set.summary()
		if a.rebootDetected && !protected[id] {
			dead, err := a.bootVolatile(ctx, id)
			if err != nil {
				return err
			}
			if dead {
				continue // Reboot recovery aborts the local images rather than extending dead leases.
			}
		}
		if err := a.renewRecoveredVolumes(ctx, id, set); err != nil {
			return fmt.Errorf("renew recovered sandbox volumes for %s: %w", id, err)
		}
		a.scheduleVolumeRenewal(id, set)
	}
	if err := a.sweepVolumeStages(ctx, claims, stagedLeases); err != nil {
		return err
	}
	return a.recoverVolumeQuota(claims)
}

// Use the native liveness check rather than journal phase or absence of a
// resource charge. Old VM directories and network records may survive a reboot
// even though the VMM no longer has the staged image open.
func (a *Agent) proveVolumeSandboxStopped(ctx context.Context, id string) error {
	if a.hasUnknownCustody(id) {
		return fs.SkipDir
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	alive, err := a.engine.IsRunning(ctx, core.Instance{ID: id})
	if err != nil {
		return err
	}
	if alive {
		return errors.New("native VM still running")
	}
	return ctx.Err()
}

// Called under the SID's exclusive removal reservation, after native absence.
// An exact lease still owns its stage, even for an adopted or suspended drive.
func (a *Agent) discardFencedVolumeOrphans(ctx context.Context, id string) error {
	a.mu.Lock()
	configured := a.volumeMgr != nil
	a.mu.Unlock()
	if !configured {
		return nil
	}
	set, unlock := a.lockVolumes(id)
	defer unlock()
	claims, err := a.volumeStageClaims(ctx)
	if err != nil {
		return err
	}
	leases := make([]volumes.Attachment, 0, len(set.bindings))
	for _, b := range set.bindings {
		if b.FenceToken != 0 {
			lease := b.Attachment
			lease.SandboxID = cmp.Or(b.stageID, id)
			leases = append(leases, lease)
		}
	}
	root := a.volumeStageRoot()
	if claims.byPhysical[id].SandboxID == "" && a.volumeStageOwnedBy(id, id) {
		if err := volumes.DiscardSandboxOrphanStages(ctx, root, id, leases); err != nil {
			return err
		}
	}
	for _, physical := range claims.byOwner[id] {
		if !a.volumeStageOwnedBy(id, physical) {
			return volumes.ErrPreconditionFailed
		}
		if a.liveVolumeStageID(id) != physical {
			// The guarded proof can retire this alias. If the worker no
			// longer resolves it, check the recorded physical ID itself.
			if err := a.proveVolumeSandboxStopped(ctx, physical); err != nil {
				return err
			}
		}
		if err := volumes.DiscardSandboxOrphanStages(ctx, root, physical, leases); err != nil {
			return err
		}
	}
	if len(leases) != 0 {
		return nil // releaseStoppedVolumes handles the retained leases.
	}
	if err := a.removeOwnedVolumeStageDirs(ctx, id, claims); err != nil {
		return err
	}
	return a.releaseVolumeQuota(id)
}

// closeVolumeStages runs after all volume operations stop, or on startup
// failure. It relinquishes process-local ownership, not the durable leases.
func (a *Agent) closeVolumeStages() error {
	var result error
	for _, entry := range a.volumeState.byID {
		for _, b := range entry.set.bindings {
			if b.staged != nil {
				result = errors.Join(result, b.staged.Close())
			}
		}
	}
	return result
}

// A live attachment stays attaching until both the monitor and the guest
// acknowledge it. Staging failure still leaves a reservation to roll back.
func (set *sandboxVolumes) beginAttach(ctx context.Context, id, node string, mount volumes.VolumeMountSpec, slot int) (volumeBinding, error) {
	_, lease, err := set.manager.BeginAttach(ctx, volumes.AttachSpec{
		VolumeID: mount.VolumeID, SandboxID: id, NodeID: node, MountPath: mount.MountPath,
		ReadOnly: mount.ReadOnly, LeaseTTL: volumes.MaxLeaseTTL,
	})
	if err != nil {
		return volumeBinding{}, err
	}
	return volumeBinding{Attachment: lease, slot: slot}, nil
}

func (b *volumeBinding) stage(ctx context.Context, manager *volumes.Manager, dir string) error {
	var err error
	b.staged, err = manager.Stage(ctx, b.VolumeID, b.FenceToken, dir)
	return err
}

func (b *volumeBinding) confirm(ctx context.Context, manager *volumes.Manager) error {
	lease, err := manager.ConfirmAttach(ctx, b.VolumeID, b.SandboxID, b.FenceToken)
	if err == nil {
		b.Attachment = lease
	}
	return err
}

// AttachSandboxVolumes prepares one ordered drive set before guest startup.
func (a *Agent) AttachSandboxVolumes(ctx context.Context, id string, specs []VolumeAttachmentRequest) ([]worker.FCVolumeDrive, error) {
	mounts, err := ValidateVolumeMounts(specs)
	if err != nil || len(mounts) == 0 {
		return nil, err
	}
	if err := volumes.ValidateSandboxID(id); err != nil {
		return nil, err
	}
	a.mu.Lock()
	manager := a.volumeMgr
	if a.closed || a.selfFenced.Load() || manager == nil {
		a.mu.Unlock()
		return nil, remoteError(refused("volumes_unavailable"))
	}
	a.wg.Add(1)
	a.mu.Unlock()
	defer a.wg.Done()
	set, unlock := a.lockVolumes(id)
	defer unlock()
	if a.selfFenced.Load() {
		return nil, remoteError(refused(AdmissionFenceNodeFenced))
	}
	if len(set.bindings) != 0 || set.cleanupPending {
		return nil, volumes.ErrVolumeBusy
	}
	dir, err := a.createVolumeStageDir(ctx, id, id)
	if err != nil {
		return nil, err
	}
	*set = sandboxVolumes{manager: manager, bindings: make([]volumeBinding, 0, len(mounts))}
	for slot, mount := range mounts {
		b, err := set.beginAttach(ctx, id, a.cfg.ID, mount, slot)
		if err == nil {
			err = b.stage(ctx, manager, dir)
		}
		if err == nil {
			err = b.confirm(ctx, manager)
		}
		if b.FenceToken != 0 {
			set.bindings = append(set.bindings, b)
		}
		if err != nil {
			rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			cleanup := a.releaseBindings(rollback, set, volumeRelease{abort: true}, nil)
			if cleanup == nil {
				set.bindings = nil
				_ = a.removeEmptyVolumeStageDir(id, false)
			} else {
				set.bindings = slices.DeleteFunc(set.bindings, func(b volumeBinding) bool { return b.FenceToken == 0 })
				for n := range set.bindings {
					b := &set.bindings[n]
					// Provision has not been dispatched; no guest has used these drives.
					b.abort, b.detached = true, true
				}
				cleanup = errors.Join(cleanup, a.saveVolumeSlots(rollback, id, set))
				a.scheduleVolumeRenewal(id, set)
			}
			cancel()
			return nil, errors.Join(err, cleanup)
		}
	}
	a.scheduleVolumeRenewal(id, set)
	for _, b := range set.bindings {
		a.emitVolumeEvent(observability.EventVolumeAttached, id, b.VolumeID)
	}
	return set.drives(), nil
}

func liveVolumePathsOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

type liveVolumeSession struct {
	instance core.Instance
	engine   liveVolumeEngine
	set      *sandboxVolumes
	maxSlots int
}

// Reserve the same active bit as suspend/remove/rewind. Drop the global
// admission lock before waiting on this sandbox's volume operation.
func (a *Agent) withLiveVolumes(ctx context.Context, id string, attaching VolumeAttachmentRequest, fence *core.ExecutionOwner, fn func(context.Context, liveVolumeSession) error) error {
	if err := volumes.ValidateSandboxID(id); err != nil {
		return err
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return ErrClosed
	}
	i, phase, payload, err := a.journal.instanceWithPayload(ctx, id)
	if err != nil {
		a.mu.Unlock()
		if errors.Is(err, sql.ErrNoRows) {
			if fence != nil && *fence != a.owner(1) {
				return errLiveVolumeOwnerMismatch
			}
			return ErrNotFound
		}
		return err
	}
	if fence != nil && *fence != i.Owner {
		a.mu.Unlock()
		return errLiveVolumeOwnerMismatch
	}
	if i.Owner.Generation == 0 || i.Owner != a.owner(i.Owner.Generation) {
		a.mu.Unlock()
		return ErrNotFound
	}
	code, failed, err := a.terminalFailureRefusalCode(ctx, a.journal.reader(), id, phase, i, payload)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	if failed {
		a.mu.Unlock()
		return remoteError(refused(code))
	}
	switch {
	case bindingTerminal(phase) || a.instanceExpired(i):
		err = ErrNotFound
	case a.selfFenced.Load() || phase != "ready" || a.active[id] || a.hasUnknownCustodyLocked(id) || a.egressIntegrityFencedLocked(id):
		err = ErrConflict
	case attaching.VolumeID != "" && a.starts.volumeConflict(attaching):
		err = volumes.ErrVolumeBusy
	}
	if err != nil {
		a.mu.Unlock()
		return err
	}
	manager := a.volumeMgr
	a.active[id] = true
	if attaching.VolumeID != "" {
		a.starts.holdVolume(attaching)
	}
	a.wg.Add(1)
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		if attaching.VolumeID != "" {
			a.starts.releaseVolume(attaching)
		}
		delete(a.active, id)
		a.mu.Unlock()
		a.wg.Done()
	}()
	set, unlock := a.lockVolumes(id)
	defer unlock()
	if a.selfFenced.Load() {
		return ErrConflict
	}
	if len(set.bindings) == 0 {
		if manager == nil {
			return ErrLiveVolumesUnsupported
		}
		set.manager = manager
	}
	engine, ok := a.engine.(liveVolumeEngine)
	if !ok {
		return ErrLiveVolumesUnsupported
	}
	maxSlots, ok := engine.SupportsLiveVolumeAttach(i.TemplateID)
	if !ok || maxSlots <= 0 || maxSlots > volumes.MaxVolumesPerSandbox {
		return ErrLiveVolumesUnsupported
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	running, err := a.engine.IsRunning(ctx, i)
	if err != nil {
		return err
	}
	if !running || a.instanceExpired(i) {
		return ErrNotFound
	}
	return fn(ctx, liveVolumeSession{instance: i, engine: engine, set: set, maxSlots: maxSlots})
}

// A lost confirmation response is indistinguishable from a failed commit.
// Recover native custody first; only then can the reservation be aborted.
func (op liveVolumeSession) mountAndConfirm(ctx context.Context, b *volumeBinding, timeout time.Duration) error {
	drive := b.drive()
	if err := op.engine.AttachLiveVolume(ctx, op.instance, drive); err != nil {
		return err
	}
	err := b.confirm(ctx, op.set.manager)
	if err == nil {
		return nil
	}
	rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	if undo := op.engine.DetachLiveVolume(rollback, op.instance, drive); undo != nil {
		return errors.Join(worker.ErrLiveVolumeRollback, err, undo)
	}
	return err
}

func (a *Agent) AttachSandboxVolume(ctx context.Context, req LiveVolumeAttachRequest) (SandboxVolumeAttachment, error) {
	return a.attachSandboxVolume(ctx, req, nil)
}

func (a *Agent) attachSandboxVolume(ctx context.Context, req LiveVolumeAttachRequest, fence *core.ExecutionOwner) (_ SandboxVolumeAttachment, err error) {
	if exporter := a.runtimePolicy.otlp.Load(); exporter != nil {
		var span observability.Span
		ctx, span = exporter.Start(ctx, "volume.attach")
		defer func() { span.End(err == nil) }()
	}
	mounts, err := volumes.ValidateVolumeMounts([]volumes.VolumeMountSpec{{VolumeID: req.VolumeID, MountPath: req.MountPath, ReadOnly: req.ReadOnly}})
	if err != nil {
		return SandboxVolumeAttachment{}, err
	}
	mount := mounts[0]
	var result SandboxVolumeAttachment
	id := req.SandboxID
	err = a.withLiveVolumes(ctx, id, VolumeAttachmentRequest{VolumeID: req.VolumeID, ReadOnly: req.ReadOnly}, fence, func(ctx context.Context, op liveVolumeSession) error {
		set := op.set
		if len(set.bindings) == 0 && set.cleanupPending {
			if err := a.releaseVolumeSetLocked(ctx, id, set, volumeRelease{}); err != nil {
				return err
			}
		}
		// Bindings stay in slot order, so the first hole is also the insertion index.
		slot := 0
		for _, b := range set.bindings {
			if b.VolumeID == mount.VolumeID || liveVolumePathsOverlap(b.MountPath, mount.MountPath) {
				return volumes.ErrVolumeBusy
			}
			if b.slot == slot {
				slot++
			}
		}
		if slot >= op.maxSlots {
			return volumes.ErrVolumeBusy
		}
		physical := a.liveVolumeStageID(id)
		if physical != id && !validPhysicalVolumeStageID(physical) {
			return volumes.ErrPreconditionFailed
		}
		var dir string
		if physical == id {
			var err error
			dir, err = a.createVolumeStageDir(ctx, id, id)
			if err != nil {
				return err
			}
		}
		b, err := set.beginAttach(ctx, id, a.cfg.ID, mount, slot)
		if err != nil {
			if physical == id && len(set.bindings) == 0 {
				_ = a.removeEmptyVolumeStageDir(id, false)
			}
			return err
		}
		if physical != id {
			err = a.claimVolumeStage(ctx, physical, set, b.Attachment)
			if err == nil {
				b.stageID = physical
				dir, err = a.createVolumeStageDir(ctx, id, physical)
			}
		}
		if err == nil {
			err = b.stage(ctx, set.manager, dir)
		}
		set.bindings = slices.Insert(set.bindings, slot, b)
		binding := &set.bindings[slot]
		if err == nil {
			// Persist intent before guest I/O; an attaching lease with
			// this exact slot may already be in use after a crash.
			err = a.saveVolumeSlots(ctx, id, set)
		}
		if err == nil {
			// Staging can outlast the request or race a queued removal.
			_, phase, currentErr := a.journal.instanceContext(ctx, id)
			switch {
			case currentErr != nil:
				err = currentErr
			case a.selfFenced.Load() || phase != "ready" || a.instanceExpired(op.instance):
				err = ErrConflict
			default:
				err = op.mountAndConfirm(ctx, binding, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
			}
		}
		if errors.Is(err, worker.ErrLiveVolumeRollback) {
			binding.abort = true
			rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			err = errors.Join(err, a.saveVolumeSlots(rollback, id, set))
			cancel()
		} else if err != nil {
			cleanup := a.finishLiveDetach(context.WithoutCancel(ctx), id, set, slot, true)
			if cleanup == nil || len(set.bindings) == 0 {
				return errors.Join(err, cleanup)
			}
			err = errors.Join(err, cleanup)
		}
		// If rollback failed, retain custody until detach or native removal
		// proves that it is safe to discard the staged file.
		a.scheduleVolumeRenewal(id, set)
		if err == nil {
			result = binding.attachment()
			a.emitVolumeEvent(observability.EventVolumeAttached, id, binding.VolumeID)
		}
		return err
	})
	return result, err
}

func (a *Agent) DetachSandboxVolume(ctx context.Context, req LiveVolumeDetachRequest) error {
	return a.detachSandboxVolume(ctx, req, nil)
}

func (a *Agent) detachSandboxVolume(ctx context.Context, req LiveVolumeDetachRequest, fence *core.ExecutionOwner) (err error) {
	if exporter := a.runtimePolicy.otlp.Load(); exporter != nil {
		var span observability.Span
		ctx, span = exporter.Start(ctx, "volume.detach")
		defer func() { span.End(err == nil) }()
	}
	if err := volumes.ValidateVolumeID(req.VolumeID); err != nil {
		return err
	}
	return a.withLiveVolumes(ctx, req.SandboxID, VolumeAttachmentRequest{}, fence, func(ctx context.Context, op liveVolumeSession) error {
		for n := range op.set.bindings {
			b := &op.set.bindings[n]
			if b.VolumeID != req.VolumeID {
				continue
			}
			if !b.detached {
				if b.staged == nil {
					return volumes.ErrVolumeBusy
				}
				if err := op.engine.DetachLiveVolume(ctx, op.instance, b.drive()); err != nil {
					return errors.Join(volumes.ErrVolumeBusy, err)
				}
			}
			return a.finishLiveDetach(ctx, req.SandboxID, op.set, n, b.abort)
		}
		if len(op.set.bindings) == 0 && op.set.cleanupPending {
			if err := a.releaseVolumeSetLocked(ctx, req.SandboxID, op.set, volumeRelease{}); err != nil {
				return err
			}
		}
		return volumes.ErrAttachmentNotFound
	})
}

// A publication failure is retried without unmounting a second time. Keep
// the slot reserved until the working copy and its exact fence are released.
func (a *Agent) finishLiveDetach(ctx context.Context, id string, set *sandboxVolumes, n int, abort bool) error {
	ctx, cancel := a.volumeCleanupContext(ctx, abort)
	defer cancel()
	b := &set.bindings[n]
	b.markDetached()
	b.abort = abort
	if err := a.saveVolumeSlots(ctx, id, set); err != nil {
		return err
	}
	if err := a.releaseBinding(ctx, set, b, volumeRelease{abort: abort}, nil); err != nil {
		return err
	}
	if !abort {
		a.emitVolumeEvent(observability.EventVolumeDetached, id, b.VolumeID)
	}
	set.bindings = slices.Delete(set.bindings, n, n+1)
	a.scheduleVolumeRenewal(id, set)
	if len(set.bindings) == 0 {
		set.cleanupPending = true
		return a.finishVolumeSetCleanup(ctx, id, set, volumeRelease{abort: abort})
	}
	return a.saveVolumeSlots(ctx, id, set)
}

func (a *Agent) ListSandboxVolumes(ctx context.Context, id string) ([]SandboxVolumeAttachment, error) {
	return a.listSandboxVolumes(ctx, id, nil)
}

func (a *Agent) listSandboxVolumes(ctx context.Context, id string, fence *core.ExecutionOwner) ([]SandboxVolumeAttachment, error) {
	var result []SandboxVolumeAttachment
	err := a.withLiveVolumes(ctx, id, VolumeAttachmentRequest{}, fence, func(_ context.Context, op liveVolumeSession) error {
		result = make([]SandboxVolumeAttachment, 0, len(op.set.bindings))
		for _, b := range op.set.bindings {
			if !b.detached && !b.abort && b.State == volumes.AttachmentStateAttached && b.staged != nil {
				result = append(result, b.attachment())
			}
		}
		return nil
	})
	return result, err
}

func (a *Agent) emitVolumeEvent(kind observability.EventType, id, volumeID string) {
	if sink := a.EventSink(); sink != nil {
		sink.Emit(observability.RuntimeEvent{Type: kind, Time: a.wallTime().UTC(), SandboxID: id, NodeID: a.cfg.ID, VolumeID: volumeID})
	}
}

func (set *sandboxVolumes) drives() []worker.FCVolumeDrive {
	drives := make([]worker.FCVolumeDrive, 0, len(set.bindings))
	for _, b := range set.bindings {
		if b.staged == nil || b.detached { // Hibernation retains the lease, not the working image.
			continue
		}
		drives = append(drives, b.drive())
	}
	return drives
}

type guestVolumeQuiescer interface {
	SyncGuestVolumeDrives(context.Context, core.Instance, []worker.FCVolumeDrive) error
	UnmountGuestVolumeDrives(context.Context, core.Instance, []worker.FCVolumeDrive) error
}

// quiesceSandboxVolumes reports whether the guest volumes are safe to release.
// The unmount fallback freezes guest writers through the subsequent removal.
func (a *Agent) quiesceSandboxVolumes(ctx context.Context, i core.Instance, unmount bool) bool {
	q, ok := a.engine.(guestVolumeQuiescer)
	if !ok || !a.volumeSummary(i.ID).bound {
		return true
	}
	set, unlock := a.lockVolumes(i.ID)
	drives := set.drives()
	unlock()
	if len(drives) == 0 {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var err error
	if unmount {
		err = q.UnmountGuestVolumeDrives(ctx, i, drives)
		if worker.OnlyGuestVolumeUnmountBusy(err) {
			if frozen, freezeErr := a.freezeGuestVolumesForRemoval(ctx, i); freezeErr != nil {
				err = errors.Join(err, freezeErr)
			} else if frozen {
				err = q.SyncGuestVolumeDrives(ctx, i, drives)
			}
		}
	} else {
		err = q.SyncGuestVolumeDrives(ctx, i, drives)
	}
	if err != nil {
		slog.WarnContext(ctx, "guest volume quiesce failed", "sandboxID", i.ID, "unmount", unmount, "error", err)
	}
	return err == nil
}

func (a *Agent) freezeGuestVolumesForRemoval(ctx context.Context, i core.Instance) (bool, error) {
	freezer, ok := a.engine.(interface {
		FreezeGuestVolumeWorkload(context.Context, core.Instance) error
	})
	if !ok {
		return false, nil
	}
	live, err := a.engine.IsRunning(ctx, i)
	if err != nil || !live {
		return false, err
	}
	if err := freezer.FreezeGuestVolumeWorkload(ctx, i); err != nil {
		return false, err
	}
	// Do not thaw: a successful sync must exclude writes until Remove stops the VM.
	return true, nil
}

type volumeRelease struct {
	suspend, abort, preserveSuspended bool
	publishDetached                   bool // Keep publication evidence from an independently proved hot detach.
}

// Budget the whole cleanup, independently of request cancellation but without
// loosening its deadline. Cleanup after a fence has no publication to wait on.
func (a *Agent) volumeCleanupContext(ctx context.Context, abort bool) (context.Context, context.CancelFunc) {
	budget := time.Duration(a.cfg.Worker.OperationTimeoutSeconds) * time.Second
	if !abort {
		budget = max(2*budget, time.Minute)
	}
	deadline := time.Now().Add(budget)
	if earlier, ok := ctx.Deadline(); ok && earlier.Before(deadline) {
		deadline = earlier
	}
	return context.WithDeadline(context.WithoutCancel(ctx), deadline)
}

// A partially completed transition is retryable without publishing twice.
// A fence cancels outstanding S3 publication, not disposal or lease cleanup.
func (a *Agent) releaseBindings(ctx context.Context, set *sandboxVolumes, mode volumeRelease, detached func(string)) error {
	var result error
	for n := range set.bindings {
		if err := a.releaseBinding(ctx, set, &set.bindings[n], mode, detached); err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

func (a *Agent) releaseBinding(ctx context.Context, set *sandboxVolumes, b *volumeBinding, mode volumeRelease, detached func(string)) error {
	if b.FenceToken == 0 || (mode.suspend || mode.preserveSuspended) && b.State == volumes.AttachmentStateSuspendedBound {
		return nil
	}
	manager := set.manager
	suspend := mode.suspend && !b.detached
	var err error
	switch {
	case suspend && !mode.abort && manager.IsObjectStore():
		err = a.commitVolumeBinding(ctx, set, b)
	case mode.abort && !(mode.publishDetached && b.detached) || a.selfFenced.Load() || b.abort || b.ReadOnly || b.State == volumes.AttachmentStateAttaching:
		err = discardVolumeStage(ctx, manager, b)
	case manager.IsObjectStore() && (b.staged != nil || b.pending.ManifestKey != ""):
		b.markDetached()
		err = a.commitVolumeBinding(ctx, set, b)
		if errors.Is(err, volumes.ErrStaleFenceToken) {
			err = discardVolumeStage(ctx, manager, b)
		}
	case b.staged != nil:
		err = manager.SyncAndRelease(ctx, b.staged)
		if !mode.suspend && errors.Is(err, volumes.ErrStaleFenceToken) {
			err = discardVolumeStage(ctx, manager, b)
		}
		if err == nil {
			b.staged = nil
		}
	}
	if err != nil {
		return err
	}
	if suspend {
		_, _, err = manager.PrepareSuspend(ctx, b.VolumeID, b.SandboxID, b.FenceToken)
		if err == nil {
			b.State = volumes.AttachmentStateSuspendedBound
		}
		return err
	}
	_, err = manager.Detach(ctx, b.VolumeID, b.SandboxID, b.FenceToken)
	if err != nil && !errors.Is(err, volumes.ErrStaleFenceToken) && !errors.Is(err, volumes.ErrAttachmentNotFound) && !errors.Is(err, volumes.ErrNotFound) {
		return err
	}
	b.FenceToken = 0
	if detached != nil {
		detached(b.VolumeID)
	}
	return nil
}

func (a *Agent) releaseSandboxVolumes(ctx context.Context, id string, suspend, abort bool) error {
	cleanup, cancel := a.volumeCleanupContext(ctx, abort)
	defer cancel()
	return a.releaseVolumeSet(cleanup, id, volumeRelease{suspend: suspend, abort: abort})
}

func (a *Agent) releaseVolatileBootVolumes(ctx context.Context, id string) error {
	_, err := a.releaseStoppedVolumes(ctx, id, volumeRelease{abort: true, preserveSuspended: true})
	return err
}

func (a *Agent) releaseVolumeSet(ctx context.Context, id string, mode volumeRelease) error {
	if !a.volumeSummary(id).bound {
		return nil
	}
	set, unlock := a.lockVolumes(id)
	defer unlock()
	return a.finishVolumeSetCleanup(ctx, id, set, mode)
}

func (a *Agent) releaseVolumeSetLocked(ctx context.Context, id string, set *sandboxVolumes, mode volumeRelease) error {
	cleanup, cancel := a.volumeCleanupContext(ctx, mode.abort)
	defer cancel()
	return a.finishVolumeSetCleanup(cleanup, id, set, mode)
}

// The caller holds the volume lock and supplies the original cleanup budget.
func (a *Agent) finishVolumeSetCleanup(cleanup context.Context, id string, set *sandboxVolumes, mode volumeRelease) error {
	if len(set.bindings) == 0 && !set.cleanupPending {
		return nil
	}
	if err := cleanup.Err(); err != nil {
		return err
	}
	detached := func(volumeID string) { a.emitVolumeEvent(observability.EventVolumeDetached, id, volumeID) }
	if len(set.bindings) != 0 {
		err := a.releaseBindings(cleanup, set, mode, detached)
		a.scheduleVolumeRenewal(id, set)
		if err != nil {
			return err
		}
	}
	// Pruning drops zero-token bindings even if writing the slots fails.
	// Keep the entry visible to teardown until both cleanup writes succeed.
	set.cleanupPending = true
	if err := a.pruneReleasedVolumes(cleanup, id, set); err != nil {
		return err
	}
	if len(set.bindings) == 0 {
		if err := a.removeVolumeStageDirs(cleanup, id); err != nil {
			return err
		}
	}
	if err := a.releaseVolumeQuota(id); err != nil {
		return err
	}
	set.cleanupPending = false
	return nil
}

func (a *Agent) pruneReleasedVolumes(ctx context.Context, id string, set *sandboxVolumes) error {
	set.bindings = slices.DeleteFunc(set.bindings, func(b volumeBinding) bool { return b.FenceToken == 0 })
	return a.saveVolumeSlots(ctx, id, set)
}

// DetachSandboxVolumes commits stopped drives and returns their leases. The
// caller must have stopped the guest before releasing its working images.
func (a *Agent) DetachSandboxVolumes(ctx context.Context, id string) error {
	return a.releaseSandboxVolumes(ctx, id, false, false)
}

func (a *Agent) resumeVolumes(ctx context.Context, id string) (context.Context, error) {
	set, unlock := a.lockVolumes(id)
	defer unlock()
	if a.selfFenced.Load() {
		return ctx, remoteError(refused(AdmissionFenceNodeFenced))
	}
	positions, err := readVolumePositions(ctx, a.journal.db, id)
	if err != nil {
		return ctx, err
	}
	if err := a.verifyResumeInventory(ctx, id, set); err != nil {
		return ctx, err
	}
	for volume, p := range positions {
		if p.Adopted || p.PendingManifestKey != "" {
			return ctx, volumes.ErrPreconditionFailed
		}
		if p.CommittedManifestKey != "" && !slices.ContainsFunc(set.bindings, func(b volumeBinding) bool {
			return b.VolumeID == volume && b.FenceToken == p.FenceToken && b.slot == p.Slot && b.committed.ManifestKey == p.CommittedManifestKey && b.committed.ManifestSHA256 == p.CommittedManifestSHA256
		}) {
			return ctx, volumes.ErrPreconditionFailed
		}
	}
	if len(set.bindings) == 0 {
		return ctx, nil
	}
	var size int64
	for n := range set.bindings {
		size += set.bindings[n].committed.SizeBytes
	}
	if size != 0 {
		if err := a.reserveVolumeQuota(ctx, id, size, len(set.bindings)); err != nil {
			return ctx, err
		}
	}
	for n := range set.bindings {
		b := &set.bindings[n]
		dir, err := a.createVolumeStageDir(ctx, id, cmp.Or(b.stageID, id))
		if err == nil {
			err = a.stageResumedVolume(ctx, set.manager, b, b.committed, dir)
		}
		if err != nil {
			rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			cleanup := a.releaseBindings(rollback, set, volumeRelease{suspend: true, abort: true}, nil)
			cancel()
			a.scheduleVolumeRenewal(id, set)
			if cleanup == nil {
				cleanup = a.releaseVolumeQuota(id)
			}
			return ctx, errors.Join(err, cleanup)
		}
	}
	a.scheduleVolumeRenewal(id, set)
	return worker.WithVolumeDrives(ctx, set.drives()), nil
}
