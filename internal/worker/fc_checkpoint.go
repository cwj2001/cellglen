package worker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"

	"golang.org/x/sys/unix"
)

// fcCheckpointFormat identifies a sparse Firecracker capture. Full and
// incremental archives carry the same descriptor and logical graph head.
const fcCheckpointFormat = "firecracker.checkpoint/2"

var fcCheckpointFiles = []string{"rootfs.ext4", "snapshot.mem", "snapshot.state"}

// fcCheckpointDescriptor is the immutable identity of one capture, written once
// when the capture is published and carried verbatim in the archive. Its
// digest is the graph head digest. Content integrity in transit is the
// checkpoint store's archive digest; locally the members are never rewritten
// (restore reflinks the rootfs and maps memory privately), so proofs compare
// the descriptor and member sizes instead of rehashing gigabytes per call.
type fcCheckpointDescriptor struct {
	Schema          string           `json:"schema"`
	SourceID        string           `json:"sourceID"`
	CaptureID       string           `json:"captureID"`
	TemplateID      string           `json:"templateID,omitempty"`
	BaseImageSHA256 string           `json:"baseImageSHA256,omitempty"`
	Vsock           bool             `json:"vsock,omitempty"`
	SharedFSSlot    int              `json:"sharedFSSlot,omitempty"`
	SharedFSGrant   string           `json:"sharedFSGrant,omitempty"`
	VCPUs           int              `json:"vcpus,omitempty"`
	MemMiB          int              `json:"memMiB,omitempty"`
	Sizes           map[string]int64 `json:"sizes"`
	Init            string           `json:"init,omitempty"`

	// Only decoded from historical descriptors. Never publish hooks in new captures.
	hasRetiredLifecycleHooks bool
}

const fcDescriptorName = "descriptor.json"
const fcRetiredLifecycleHooksStage = "retired lifecycle hooks"

// ErrRetiredCheckpointHooks refuses execution of captured RAM that may still
// contain an envd capable of running the retired lifecycle hooks.
var ErrRetiredCheckpointHooks = errors.New("checkpoint memory contains retired lifecycleHooks; use rootfs or volumes_only cold restore where supported, or create a new checkpoint from a sandbox started without lifecycleHooks")

func (d fcCheckpointDescriptor) checkMemoryRestore() error {
	if d.hasRetiredLifecycleHooks {
		return &StartupError{cause: ErrRetiredCheckpointHooks, stage: fcRetiredLifecycleHooksStage, cleanupComplete: true}
	}
	return nil
}

// CheckMemoryRestore checks the saved descriptor before callers make memory
// restore changes. Descriptorless legacy raw captures still need separate proof.
func (f *Firecracker) CheckMemoryRestore(snapshotID string) error {
	if !identifier.MatchString(snapshotID) {
		return errors.New("invalid snapshot ID")
	}
	_, err := readFCMemoryRestoreDescriptor(filepath.Join(f.Config().Home, "snapshots", snapshotID))
	return err
}

func readFCMemoryRestoreDescriptor(dir string) (fcCheckpointDescriptor, error) {
	d, err := readFCOptionalDescriptor(dir)
	if err != nil {
		return d, &StartupError{cause: err, stage: "validation", cleanupComplete: true}
	}
	return d, d.checkMemoryRestore()
}

func readFCOptionalDescriptor(dir string) (fcCheckpointDescriptor, error) {
	d, _, err := readFCDescriptor(dir)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return d, err
}

func validFCInit(init string) bool {
	return init == "" || init == fctemplate.OCIInit
}

func bootArgsForInit(init string) string {
	return (fctemplate.Manifest{Init: init}).BootArgs()
}

func (d fcCheckpointDescriptor) valid() bool {
	if d.Schema != fcCheckpointFormat || !identifier.MatchString(d.SourceID) || len(d.CaptureID) != 32 || (d.TemplateID != "" && !validTemplateID(d.TemplateID)) || len(d.Sizes) != len(fcCheckpointFiles) {
		return false
	}
	if !validFCInit(d.Init) || d.BaseImageSHA256 != "" && !validSHA256(d.BaseImageSHA256) {
		return false
	}
	if d.SharedFSGrant != "" {
		if _, err := firecracker.SlotGuestCID(d.SharedFSSlot); err != nil || !validSHA256(d.SharedFSGrant) {
			return false
		}
	} else if d.SharedFSSlot != 0 {
		return false
	}
	if (d.VCPUs != 0 || d.MemMiB != 0) && (d.VCPUs < 1 || d.VCPUs > 32 || d.MemMiB < 128 || d.MemMiB > 1048576) {
		return false
	}
	if _, err := hex.DecodeString(d.CaptureID); err != nil {
		return false
	}
	for _, name := range fcCheckpointFiles {
		if d.Sizes[name] < 1 {
			return false
		}
	}
	return true
}

func (d fcCheckpointDescriptor) matchesDisk(diskMiB int) bool {
	return diskMiB > 0 && int64(diskMiB) <= (1<<63-1)/fctemplate.MiB && d.Sizes["rootfs.ext4"] == int64(diskMiB)*fctemplate.MiB
}

func (d fcCheckpointDescriptor) write(dir string) error {
	if d.Sizes == nil {
		d.Sizes = make(map[string]int64, len(fcCheckpointFiles))
		for _, name := range fcCheckpointFiles {
			info, err := os.Lstat(filepath.Join(dir, name))
			if err != nil || !info.Mode().IsRegular() || info.Size() < 1 {
				return errors.New("Firecracker capture member unavailable")
			}
			d.Sizes[name] = info.Size()
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	d.Schema, d.CaptureID = fcCheckpointFormat, hex.EncodeToString(nonce[:])
	if !d.valid() {
		return errors.New("invalid Firecracker capture descriptor")
	}
	return writeFCJSON(filepath.Join(dir, fcDescriptorName), d)
}

func (f *Firecracker) writeCaptureDescriptor(dir string, i core.Instance, sizes map[string]int64) error {
	d := fcCheckpointDescriptor{Sizes: sizes}
	// The installed template may have changed or been retired since boot.
	// Preserve the actual devices, including after a paused-agent restart.
	slot, err := f.readNetwork(i.ID)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	d.SourceID, d.TemplateID = i.ID, i.TemplateID
	d.BaseImageSHA256, d.Vsock = slot.BaseImageSHA256, slot.Vsock
	if slot.RootfsInit != nil {
		d.Init = *slot.RootfsInit
	} else {
		// Older custody records did not pin the rootfs boot contract.
		t, _ := f.snapshotTemplate(i.TemplateID)
		d.Init = t.Init
	}
	if len(slot.SharedDirs) != 0 {
		d.SharedFSSlot, d.SharedFSGrant = slot.Index, sharedDirGrantDigest(slot.SharedDirs)
	}
	d.VCPUs, d.MemMiB = i.CPUCount, i.MemoryMB
	if err := d.write(dir); err != nil {
		return err
	}
	// The descriptor is also the durable rollback record for the pin.
	return f.pinSnapshotBase(d.BaseImageSHA256, filepath.Base(dir))
}

func (m *fcHibernationMetadata) matches(d fcCheckpointDescriptor) bool {
	return (m.TemplateID == "" || m.TemplateID == d.TemplateID) && m.MemLogicalBytes == d.Sizes["snapshot.mem"] &&
		m.RootfsLogicalBytes == d.Sizes["rootfs.ext4"] && m.StateLogicalBytes == d.Sizes["snapshot.state"]
}

// Iterate one consistent catalog, including the unnamed legacy entry. Do not
// take another registry lock or perform artifact I/O inside the loop.
func (f *Firecracker) checkpointTemplates(yield func(fcValidatedTemplate) bool) {
	f.tplMu.RLock()
	defer f.tplMu.RUnlock()
	f.checkpointTemplatesLocked(yield)
}

func (f *Firecracker) checkpointTemplatesLocked(yield func(fcValidatedTemplate) bool) {
	if len(f.templates) == 0 && f.validatedTemplate.Validate() == nil {
		if !yield(fcValidatedTemplate{manifest: f.validatedTemplate, cacheDir: f.template, identity: f.validatedIdentity}) {
			return
		}
	}
	for _, t := range f.templates {
		if !yield(t) {
			return
		}
	}
	for _, t := range f.dynamicTemplates {
		if !yield(t) {
			return
		}
	}
}

func (f *Firecracker) templateIdentity() (fctemplate.Manifest, error) {
	var t fctemplate.Manifest
	for entry := range f.checkpointTemplates {
		if t != (fctemplate.Manifest{}) {
			return fctemplate.Manifest{}, errors.New("validated Firecracker template identity requires template selection")
		}
		t = entry.manifest
	}
	if err := t.Validate(); err != nil {
		return t, errors.New("validated Firecracker template identity unavailable")
	}
	return t, nil
}

// Resolve the manifest and cache together. An online template takes precedence
// over the unnamed legacy template even on a single-template worker.
func (f *Firecracker) snapshotTemplate(templateID string) (fctemplate.Manifest, string) {
	t, ok := f.registeredTemplate(templateID)
	if !ok && len(f.templates) == 0 {
		return f.validatedTemplate, f.template
	}
	return t.manifest, t.cacheDir
}

func (f *Firecracker) templateIdentityFor(templateID string) (fctemplate.Manifest, error) {
	t, _ := f.snapshotTemplate(templateID)
	if err := t.Validate(); err != nil {
		return t, errors.New("validated Firecracker template identity unavailable")
	}
	return t, nil
}

func runtimeIdentityForManifest(t fctemplate.Manifest) checkpointstore.RuntimeIdentity {
	return checkpointstore.RuntimeIdentity{Architecture: hostCheckpointArchitecture(), Format: fcCheckpointFormat,
		EngineSHA256: t.FirecrackerSHA256, FirmwareSHA256: t.KernelSHA256, EnvdSHA256: t.EnvdSHA256,
		BaseImageSHA256: t.BaseImageSHA256, CPUCount: t.VCPUs, MemoryMB: t.MemMiB, DiskSizeMB: t.DiskSizeMB, RAMBytes: int64(t.MemMiB) << 20}
}

const fcTemplateBasePrefix = "template-"

func (f *Firecracker) pinTemplateForBase(baseSnapshotID, templateID string, runtime checkpointstore.RuntimeIdentity) (fcValidatedTemplate, bool) {
	identity, ok := strings.CutPrefix(baseSnapshotID, fcTemplateBasePrefix)
	if !ok || !firecracker.ValidSnapshotID(baseSnapshotID) {
		return fcValidatedTemplate{}, false
	}
	f.tplMu.Lock()
	defer f.tplMu.Unlock()
	_, dynamic := f.dynamicTemplates[templateID]
	for entry := range f.checkpointTemplatesLocked {
		if templateID != "" && entry.id != templateID && (entry.id != "" || dynamic) {
			continue
		}
		if entry.cacheDir == "" || filepath.Base(entry.cacheDir) != baseSnapshotID || runtimeIdentityForManifest(entry.manifest) != runtime {
			continue
		}
		digest, err := entry.manifest.Identity()
		if err == nil && digest == identity {
			f.pinTemplateCacheLocked(entry.cache)
			return entry, true
		}
	}
	return fcValidatedTemplate{}, false
}

func fcTemplateSnapshotBase(id string, t fctemplate.Manifest) fcSnapshotBase {
	return fcSnapshotBase{
		BaseSnapshotID: id, BaseMemSHA256: t.SnapshotMemSHA256, BaseMemBytes: t.SnapshotMemBytes,
		BaseRootfsSHA256: t.RootfsSHA256, BaseRootfsBytes: t.RootfsBytes,
		BaseChunkedV3: t.Schema == fctemplate.SchemaV3,
	}
}

// runtimeIdentity binds checkpoints to the validated cached VMM, kernel, envd
// and geometry, never mutable source metadata or unchecked configuration.
func (f *Firecracker) runtimeIdentity() (checkpointstore.RuntimeIdentity, error) {
	t, err := f.templateIdentity()
	if err != nil {
		return checkpointstore.RuntimeIdentity{}, err
	}
	return runtimeIdentityForManifest(t), nil
}

func (f *Firecracker) runtimeIdentityFor(templateID string) (checkpointstore.RuntimeIdentity, error) {
	t, err := f.templateIdentityFor(templateID)
	if err != nil {
		return checkpointstore.RuntimeIdentity{}, err
	}
	return runtimeIdentityForManifest(t), nil
}

func (f *Firecracker) verifyPinnedRuntime(identity checkpointstore.RuntimeIdentity) error {
	c := f.Config()
	if pinnedFile(c.Firecracker, identity.EngineSHA256) != nil || pinnedFile(c.Kernel, identity.FirmwareSHA256) != nil {
		return errors.New("receiver VMM or kernel pin changed")
	}
	return nil
}

func (f *Firecracker) CheckpointCompatible(identity checkpointstore.RuntimeIdentity) error {
	matched := false
	for entry := range f.checkpointTemplates {
		if entry.manifest.Validate() == nil && runtimeIdentityForManifest(entry.manifest) == identity {
			matched = true
			break
		}
	}
	if !matched {
		return errors.New("checkpoint runtime incompatible with receiver")
	}
	return f.verifyPinnedRuntime(identity)
}

// TemplateCheckpointCompatible binds a checkpoint runtime identity to one
// exact validated template on this receiver rather than any template on the node.
func (f *Firecracker) TemplateCheckpointCompatible(templateID string, identity checkpointstore.RuntimeIdentity) error {
	local, err := f.runtimeIdentityFor(templateID)
	if err != nil {
		return err
	}
	if identity != local {
		return errors.New("checkpoint runtime incompatible with receiver template")
	}
	return f.verifyPinnedRuntime(local)
}

// fcCaptureEvidence derives NativeID/NativeDigest from the published
// descriptor and proves the members still have their recorded sizes. Nothing
// is read from the guest.
func (f *Firecracker) fcCaptureEvidence(sourceID, snapshotID string) (CheckpointCapture, []byte, error) {
	return f.fcCaptureEvidenceFor(sourceID, "", snapshotID, nil)
}

func (f *Firecracker) fcCaptureEvidenceFor(sourceID, templateID, snapshotID string, expectedRuntime *checkpointstore.RuntimeIdentity) (CheckpointCapture, []byte, error) {
	local, err := f.fcReadLocalCapture(context.Background(), sourceID, templateID, snapshotID, expectedRuntime, false)
	return local.evidence, local.descriptor, err
}

type fcLocalCapture struct {
	dir        string
	evidence   CheckpointCapture
	descriptor []byte
	compact    *fcHibernationMetadata
}

func (f *Firecracker) fcReadLocalCapture(ctx context.Context, sourceID, templateID, snapshotID string, expectedRuntime *checkpointstore.RuntimeIdentity, proofOnly bool) (fcLocalCapture, error) {
	var zero fcLocalCapture
	dir := filepath.Join(f.Config().Home, "snapshots", snapshotID)
	if info, err := os.Lstat(filepath.Join(dir, "complete")); err != nil || !info.Mode().IsRegular() {
		return zero, errors.New("Firecracker capture is not published")
	}
	d, encoded, err := readFCDescriptor(dir)
	if err != nil || d.SourceID != sourceID {
		return zero, errors.New("Firecracker capture identity unavailable")
	}
	if templateID != "" && d.TemplateID != "" && d.TemplateID != templateID {
		return zero, errors.New("Firecracker capture template mismatch")
	}
	compact, err := readFCHibernation(dir)
	if err != nil {
		return zero, err
	}
	rawDir := dir
	if compact != nil {
		if !compact.matches(d) {
			return zero, errors.New("Firecracker hibernation descriptor mismatch")
		}
		if err = compact.provePayloads(ctx, dir); err != nil {
			return zero, err
		}
		rawDir = "" // the descriptor, not a raw file, carries disk geometry
	} else {
		for _, name := range fcCheckpointFiles {
			if !fcFileHasSize(filepath.Join(dir, name), d.Sizes[name]) {
				return zero, errors.New("Firecracker capture member changed")
			}
		}
	}
	effectiveTemplate := templateID
	if effectiveTemplate == "" {
		effectiveTemplate = d.TemplateID
	}
	var runtime checkpointstore.RuntimeIdentity
	switch {
	case proofOnly && d.TemplateID != "":
		// A tagged capture can outlive its registration. Only custody
		// proof may use the journaled runtime instead of a live template.
		runtime = *expectedRuntime
		if t, installed := f.registeredTemplate(d.TemplateID); installed {
			runtime = runtimeIdentityForManifest(t.manifest)
		}
	case effectiveTemplate != "":
		t, terr := f.templateIdentityFor(effectiveTemplate)
		if terr != nil {
			return zero, terr
		}
		runtime = runtimeIdentityForManifest(t)
	case expectedRuntime != nil:
		if err = f.CheckpointCompatible(*expectedRuntime); err != nil {
			return zero, err
		}
		runtime = *expectedRuntime
	default:
		resolved, rerr := f.resolveUntaggedDescriptorRuntime(d, rawDir)
		if rerr != nil {
			return zero, rerr
		}
		runtime = resolved
	}
	if d.VCPUs != 0 {
		runtime.CPUCount, runtime.MemoryMB, runtime.RAMBytes = d.VCPUs, d.MemMiB, int64(d.MemMiB)<<20
	}
	if expectedRuntime != nil && runtime != *expectedRuntime {
		return zero, errors.New("Firecracker capture runtime mismatch")
	}
	if !d.matchesDisk(runtime.DiskSizeMB) {
		return zero, errors.New("Firecracker capture disk size mismatch")
	}
	if rawDir != "" {
		if err = validateFCRootfs(rawDir, runtime.DiskSizeMB); err != nil {
			return zero, err
		}
	}
	return fcLocalCapture{dir: dir, evidence: fcEvidence(encoded, "platform-"+snapshotID+":capture", runtime), descriptor: encoded, compact: compact}, nil
}

// resolveUntaggedDescriptorRuntime binds a legacy capture/archive whose
// descriptor omits templateID to a multi-template node only when exactly one
// validated template matches raw disk geometry; zero or ambiguous matches fail
// closed.
func (f *Firecracker) resolveUntaggedDescriptorRuntime(d fcCheckpointDescriptor, dir string) (checkpointstore.RuntimeIdentity, error) {
	var matched checkpointstore.RuntimeIdentity
	matches := 0
	for entry := range f.checkpointTemplates {
		t := entry.manifest
		if t.Validate() == nil && d.matchesDisk(t.DiskSizeMB) {
			matched = runtimeIdentityForManifest(t)
			matches++
		}
	}
	switch matches {
	case 0:
		return checkpointstore.RuntimeIdentity{}, errors.New("Firecracker rootfs raw device length does not match diskSizeMB")
	case 1:
		if dir != "" {
			return matched, validateFCRootfs(dir, matched.DiskSizeMB)
		}
		return matched, nil
	default:
		return checkpointstore.RuntimeIdentity{}, errors.New("untagged Firecracker capture is ambiguous across multiple templates")
	}
}

func readFCDescriptor(dir string) (fcCheckpointDescriptor, []byte, error) {
	file, err := os.OpenFile(filepath.Join(dir, fcDescriptorName), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return fcCheckpointDescriptor{}, nil, err
	}
	defer file.Close()
	var decoded struct {
		fcCheckpointDescriptor
		LifecycleHooks json.RawMessage `json:"lifecycleHooks"`
	}
	encoded, err := io.ReadAll(io.LimitReader(file, 1<<16+1))
	if err != nil || len(encoded) > 1<<16 || json.Unmarshal(encoded, &decoded) != nil || !decoded.valid() {
		return fcCheckpointDescriptor{}, nil, errors.New("Firecracker capture descriptor invalid")
	}
	d := decoded.fcCheckpointDescriptor
	d.hasRetiredLifecycleHooks = decoded.LifecycleHooks != nil
	return d, encoded, nil
}

func fcEvidence(descriptor []byte, reference string, runtime checkpointstore.RuntimeIdentity) CheckpointCapture {
	digest := digestBytes(descriptor)
	return CheckpointCapture{Reference: reference, NativeID: "snap_" + digest[:32], NativeDigest: "sha256:" + digest, Runtime: runtime}
}

func fcCheckpointGraph(evidence CheckpointCapture, capturedAt time.Time) CheckpointGraph {
	return CheckpointGraph{HeadID: evidence.NativeID, CapturedAt: capturedAt.UTC(), Members: []CheckpointMember{{ID: evidence.NativeID, Digest: evidence.NativeDigest, Name: "capture", Scope: "full"}}}
}

func (f *Firecracker) fcExportCapture(ctx context.Context, snapshot core.Snapshot, captured CheckpointCapture) (fcLocalCapture, error) {
	id, err := fcSnapshotID(snapshot.EngineRef)
	if err != nil || captured.Reference != snapshot.EngineRef {
		return fcLocalCapture{}, errors.New("invalid checkpoint export identity")
	}
	local, err := f.fcReadLocalCapture(ctx, snapshot.SourceID, "", id, &captured.Runtime, false)
	if err != nil || local.evidence != captured {
		return fcLocalCapture{}, errors.New("captured artifact identity changed or unavailable")
	}
	return local, nil
}

// A portable incremental archive has exactly one overlay over its raw base.
// Layered captures must use the full export, which composes all memory diffs.
func (m *fcHibernationMetadata) canExportDiff() bool {
	return m != nil && m.Mode == fcHibernationModeDiff && m.ParentSnapshotID == ""
}

// DiffBaseSnapshotID identifies the raw base named by a verified A2.1 diff.
func (f *Firecracker) DiffBaseSnapshotID(ctx context.Context, snapshot core.Snapshot, captured CheckpointCapture) (string, bool, error) {
	local, err := f.fcExportCapture(ctx, snapshot, captured)
	if err != nil {
		return "", false, err
	}
	if !local.compact.canExportDiff() {
		return "", false, nil
	}
	return local.compact.BaseSnapshotID, true, nil
}

// ExportCheckpoint publishes only a complete, synced archive: interrupted exports
// remain at a private sibling .partial path and are replaced on the next attempt.
func (f *Firecracker) ExportCheckpoint(ctx context.Context, snapshot core.Snapshot, captured CheckpointCapture, destination string) error {
	return f.exportCheckpoint(ctx, snapshot, captured, destination, false)
}

// ExportDiffCheckpoint exports the local A2.1 payloads without reading the base.
func (f *Firecracker) ExportDiffCheckpoint(ctx context.Context, snapshot core.Snapshot, captured CheckpointCapture, destination string) error {
	return f.exportCheckpoint(ctx, snapshot, captured, destination, true)
}

// ExportTemplateBaseCheckpoint publishes a Full archive of a verified pristine template.
func (f *Firecracker) ExportTemplateBaseCheckpoint(ctx context.Context, baseSnapshotID, templateID string, runtime checkpointstore.RuntimeIdentity, destination string) error {
	if err := validateFCExportDestination(destination); err != nil {
		return err
	}
	entry, ok := f.pinTemplateForBase(baseSnapshotID, templateID, runtime)
	if !ok {
		return errors.New("Firecracker template base identity unavailable")
	}
	defer f.releaseTemplate(entry.cache)
	t, dir := entry.manifest, entry.cacheDir
	verified, err := fcTemplateSnapshotBase(baseSnapshotID, t).open(ctx, dir)
	if err != nil {
		return err
	}
	defer verified.close()
	verifyState := func() error {
		in, err := openFCImage(filepath.Join(dir, "snapshot.state"), os.O_RDONLY, t.SnapshotStateBytes)
		if err != nil {
			return err
		}
		defer in.Close()
		return in.verifyTemplateDigest(ctx, t.SnapshotStateBytes, t.SnapshotStateSHA256, t.Schema == fctemplate.SchemaV3)
	}
	if err = verifyState(); err != nil {
		return err
	}
	d := fcCheckpointDescriptor{
		Schema: fcCheckpointFormat, SourceID: baseSnapshotID, TemplateID: templateID,
		BaseImageSHA256: t.BaseImageSHA256, Vsock: t.Vsock, Init: t.Init,
		CaptureID: baseSnapshotID[len(fcTemplateBasePrefix) : len(fcTemplateBasePrefix)+32],
		Sizes: map[string]int64{
			"rootfs.ext4": t.RootfsBytes, "snapshot.mem": t.SnapshotMemBytes, "snapshot.state": t.SnapshotStateBytes,
		},
	}
	if !d.valid() {
		return errors.New("invalid Firecracker template checkpoint descriptor")
	}
	encoded, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return publishFCCheckpointArchive(destination, func(out io.Writer) error {
		return writeFCFullArchive(ctx, out, dir, encoded, f.ParallelZstdWorkers)
	}, func() error {
		if err := verified.unchanged(); err != nil {
			return err
		}
		return verifyState()
	})
}

func (f *Firecracker) exportCheckpoint(ctx context.Context, snapshot core.Snapshot, captured CheckpointCapture, destination string, incremental bool) error {
	if err := validateFCExportDestination(destination); err != nil {
		return err
	}
	local, err := f.fcExportCapture(ctx, snapshot, captured)
	if err != nil {
		return err
	}
	if local.compact != nil {
		defer f.releaseTemplate(f.pinTemplateBase(local.compact.BaseSnapshotID))
	}
	if incremental && !local.compact.canExportDiff() {
		return errors.New("Firecracker capture is not incremental")
	}
	return publishFCCheckpointArchive(destination, func(out io.Writer) error {
		if incremental {
			return local.writeDiffArchive(ctx, out, f.ParallelZstdWorkers)
		}
		return local.writeFullArchive(ctx, out, filepath.Dir(destination), f.ParallelZstdWorkers)
	}, func() error {
		again, err := f.fcExportCapture(ctx, snapshot, captured)
		if err != nil || (local.compact == nil) != (again.compact == nil) ||
			local.compact != nil && *local.compact != *again.compact {
			return errors.New("captured artifact changed during export")
		}
		return nil
	})
}

func validateFCExportDestination(destination string) error {
	if !filepath.IsAbs(destination) || filepath.Clean(destination) != destination {
		return errors.New("invalid checkpoint export identity")
	}
	return existingPrivateDir(filepath.Dir(destination))
}

func publishFCCheckpointArchive(destination string, write func(io.Writer) error, verify func() error) error {
	if _, err := os.Lstat(destination); !os.IsNotExist(err) {
		return errors.New("checkpoint export destination already exists or unavailable")
	}
	partial := destination + ".partial"
	if err := os.Remove(partial); err != nil && !os.IsNotExist(err) {
		return err
	}
	out, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return errors.New("checkpoint export destination unavailable")
	}
	defer out.Close()
	if err = write(out); err != nil {
		return err
	}
	if err = out.Sync(); err != nil {
		return err
	}
	parent, err := os.Open(filepath.Dir(destination))
	if err != nil {
		return err
	}
	defer parent.Close()
	if err = verify(); err != nil {
		return err
	}
	if err = os.Rename(partial, destination); err != nil {
		return err
	}
	return parent.Sync()
}

func (local fcLocalCapture) writeFullArchive(ctx context.Context, out io.Writer, parentDir string, workers int) error {
	dir := local.dir
	if compact := local.compact; compact != nil {
		base, err := compact.fcSnapshotBase.open(ctx, filepath.Join(filepath.Dir(dir), compact.BaseSnapshotID))
		if err != nil {
			return err
		}
		defer base.close()
		tmp, err := os.MkdirTemp(parentDir, ".fc-export-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		if err = compact.materialize(ctx, dir, base, fcMaterialization{memDir: tmp, rootfsDir: tmp}); err != nil {
			return err
		}
		dir = tmp
	}
	return writeFCFullArchive(ctx, out, dir, local.descriptor, workers)
}

func writeFCFullArchive(ctx context.Context, out io.Writer, dir string, descriptor []byte, workers int) error {
	members := make([]checkpointstore.ArchiveSourceMember, 0, len(fcCheckpointFiles))
	for _, name := range fcCheckpointFiles {
		members = append(members, checkpointstore.ArchiveSourceMember{Name: name, Path: filepath.Join(dir, name)})
	}
	return checkpointstore.WriteFullArchiveWithWorkers(ctx, out, descriptor, members, workers)
}

func (local fcLocalCapture) writeDiffArchive(ctx context.Context, out io.Writer, workers int) (err error) {
	compact := local.compact
	members := [...]struct {
		name    string
		size    int64
		payload fcHibernationPayload
		mode    uint8
	}{
		{"rootfs.ext4", compact.RootfsLogicalBytes, compact.RootfsPayload, checkpointstore.ArchiveMemberModeOverlay},
		{"snapshot.mem", compact.MemLogicalBytes, compact.MemPayload, checkpointstore.ArchiveMemberModeOverlay},
		{"snapshot.state", compact.StateLogicalBytes, compact.StatePayload, checkpointstore.ArchiveMemberModeReplace},
	}
	w, err := checkpointstore.NewDiffArchiveWriterWithWorkers(out, local.descriptor, len(members), workers)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, w.Close()) }()
	for _, member := range members {
		if err = w.BeginMember(member.name, member.size, member.mode); err != nil {
			return err
		}
		if err = decodeFCPayload(ctx, filepath.Join(local.dir, member.payload.File), member.payload, member.size, nil, w.WriteExtent); err != nil {
			return err
		}
		if err = w.EndMember(); err != nil {
			return err
		}
	}
	return nil
}

// PrepareCheckpointArchive leaves the self-contained export in place and reads
// only its descriptor to prove the immutable captured head is unchanged.
func (f *Firecracker) PrepareCheckpointArchive(ctx context.Context, source *os.File, path string, evidence CheckpointCapture, maxArchiveBytes int64) error {
	return f.PrepareTemplateCheckpointArchive(ctx, "", source, path, evidence, maxArchiveBytes)
}

// PrepareTemplateCheckpointArchive additionally verifies the journal's logical
// template selection, even when two IDs share the same runtime.
func (f *Firecracker) PrepareTemplateCheckpointArchive(ctx context.Context, templateID string, source *os.File, path string, evidence CheckpointCapture, maxArchiveBytes int64) error {
	info, err := source.Stat()
	if err != nil || info.Size() < 1 || maxArchiveBytes < 1 {
		return errors.New("checkpoint archive invalid")
	}
	if info.Size() > maxArchiveBytes {
		return ErrCheckpointArchiveTooLarge
	}
	prepared, err := privateFile(path, 0600)
	if err != nil {
		return err
	}
	defer prepared.Close()
	reader, err := checkpointstore.NewArchiveReader(prepared)
	if err != nil {
		return err
	}
	defer reader.Close()
	graph, err := f.InspectTemplateCheckpointArchive(ctx, templateID, reader, evidence.Runtime)
	if err != nil {
		return err
	}
	if head, ok := graph.Head(); !ok || head.ID != evidence.NativeID || head.Digest != evidence.NativeDigest {
		return errors.New("prepared archive changed immutable captured head")
	}
	return nil
}

// InspectCheckpointArchive validates only the bounded descriptor and receiver
// runtime identity, then returns the graph. Import validates member structure
// during its single decode pass. Inspection grants no execution capability.
func (f *Firecracker) InspectCheckpointArchive(ctx context.Context, file checkpointstore.ArchiveReader, identity checkpointstore.RuntimeIdentity) (CheckpointGraph, error) {
	return f.InspectTemplateCheckpointArchive(ctx, "", file, identity)
}

// InspectTemplateCheckpointArchive validates the bounded descriptor against
// both the selected receiver template (when provided) and runtime identity,
// refusing cross-template or ambiguous untagged archives before import staging.
func (f *Firecracker) InspectTemplateCheckpointArchive(ctx context.Context, templateID string, file checkpointstore.ArchiveReader, identity checkpointstore.RuntimeIdentity) (CheckpointGraph, error) {
	var graph CheckpointGraph
	d, encoded, _, err := fcReadArchiveDescriptor(ctx, file)
	if err != nil {
		return graph, err
	}
	if d.TemplateID != "" {
		if templateID != "" && d.TemplateID != templateID {
			return graph, errors.New("checkpoint archive template does not match selected template")
		}
		templateID = d.TemplateID
	} else {
		resolved, err := f.resolveUntaggedDescriptorRuntime(d, "")
		if err != nil {
			return graph, err
		}
		if resolved != identity {
			return graph, errors.New("checkpoint runtime incompatible with receiver template")
		}
	}
	if templateID != "" {
		err = f.TemplateCheckpointCompatible(templateID, identity)
	} else {
		// The untagged lookup above already proved a unique runtime.
		err = f.verifyPinnedRuntime(identity)
	}
	if err != nil {
		return graph, err
	}
	if d.BaseImageSHA256 != identity.BaseImageSHA256 || d.VCPUs != 0 && (d.VCPUs != identity.CPUCount || d.MemMiB != identity.MemoryMB) {
		return graph, errors.New("checkpoint device or machine configuration mismatch")
	}
	if !d.matchesDisk(identity.DiskSizeMB) {
		return graph, errors.New("checkpoint rootfs raw device length does not match runtime geometry")
	}
	return fcCheckpointGraph(fcEvidence(encoded, "", identity), time.Unix(0, 0)), nil
}
