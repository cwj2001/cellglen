package worker

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/sys/unix"
)

// fcCheckpointFormat is a self-contained single-Full sparse archive: a bounded
// descriptor followed by one zstd extent stream in fcCheckpointFiles order.
// Extent offsets and non-tail lengths are 4 KiB aligned to bound write syscalls.
// There is no image or parent lineage; runtime identity binds the template.
const fcCheckpointFormat = "firecracker.checkpoint/2"

var fcCheckpointFiles = []string{"rootfs.ext4", "snapshot.mem", "snapshot.state"}

// fcCheckpointDescriptor is the immutable identity of one capture, written once
// when the capture is published and carried verbatim in the archive. Its
// digest is the graph head digest. Content integrity in transit is the
// checkpoint store's archive digest; locally the members are never rewritten
// (restore reflinks the rootfs and maps memory privately), so proofs compare
// the descriptor and member sizes instead of rehashing gigabytes per call.
type fcCheckpointDescriptor struct {
	Schema     string           `json:"schema"`
	SourceID   string           `json:"sourceID"`
	CaptureID  string           `json:"captureID"`
	TemplateID string           `json:"templateID,omitempty"`
	Sizes      map[string]int64 `json:"sizes"`
}

const fcDescriptorName = "descriptor.json"

func (d fcCheckpointDescriptor) valid() bool {
	if d.Schema != fcCheckpointFormat || !identifier.MatchString(d.SourceID) || len(d.CaptureID) != 32 || (d.TemplateID != "" && !identifier.MatchString(d.TemplateID)) || len(d.Sizes) != len(fcCheckpointFiles) {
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

// writeFCDescriptor records the identity of a fully written capture directory.
// It must run before "complete" is published.
func writeFCDescriptor(dir, sourceID string) error {
	return writeFCTemplateDescriptor(dir, sourceID, "")
}

func writeFCTemplateDescriptor(dir, sourceID, templateID string) error {
	sizes := make(map[string]int64, len(fcCheckpointFiles))
	for _, name := range fcCheckpointFiles {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() || info.Size() < 1 {
			return errors.New("Firecracker capture member unavailable")
		}
		sizes[name] = info.Size()
	}
	return writeFCSizedDescriptor(dir, sourceID, templateID, sizes)
}

func writeFCSizedDescriptor(dir, sourceID, templateID string, sizes map[string]int64) error {
	if templateID != "" && !identifier.MatchString(templateID) {
		return errors.New("invalid Firecracker capture template identifier")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	d := fcCheckpointDescriptor{Schema: fcCheckpointFormat, SourceID: sourceID, CaptureID: hex.EncodeToString(nonce[:]), TemplateID: templateID, Sizes: sizes}
	return writeFCJSON(filepath.Join(dir, fcDescriptorName), d)
}

func (m *fcHibernationMetadata) matches(d fcCheckpointDescriptor) bool {
	return (m.TemplateID == "" || m.TemplateID == d.TemplateID) && m.MemLogicalBytes == d.Sizes["snapshot.mem"] &&
		m.RootfsLogicalBytes == d.Sizes["rootfs.ext4"] && m.StateLogicalBytes == d.Sizes["snapshot.state"]
}

func (f *Firecracker) templateIdentity() (fctemplate.Manifest, error) {
	if len(f.templates) > 0 {
		if len(f.templateOrder) == 1 {
			t := f.templates[f.templateOrder[0]].manifest
			if err := t.Validate(); err != nil {
				return t, errors.New("validated Firecracker template identity unavailable")
			}
			return t, nil
		}
		return fctemplate.Manifest{}, errors.New("validated Firecracker template identity requires template selection")
	}
	t := f.validatedTemplate
	if err := t.Validate(); err != nil {
		return t, errors.New("validated Firecracker template identity unavailable")
	}
	return t, nil
}

func (f *Firecracker) templateIdentityFor(templateID string) (fctemplate.Manifest, error) {
	if len(f.templates) > 0 {
		tpl, ok := f.templates[templateID]
		if !ok {
			return fctemplate.Manifest{}, errors.New("validated Firecracker template identity unavailable")
		}
		if err := tpl.manifest.Validate(); err != nil {
			return tpl.manifest, errors.New("validated Firecracker template identity unavailable")
		}
		return tpl.manifest, nil
	}
	return f.templateIdentity()
}

func runtimeIdentityForManifest(t fctemplate.Manifest) checkpointstore.RuntimeIdentity {
	return checkpointstore.RuntimeIdentity{Architecture: hostCheckpointArchitecture(), Format: fcCheckpointFormat, EngineSHA256: t.FirecrackerSHA256, FirmwareSHA256: t.KernelSHA256, EnvdSHA256: t.EnvdSHA256, CPUCount: t.VCPUs, MemoryMB: t.MemMiB, DiskSizeMB: t.DiskSizeMB, RAMBytes: int64(t.MemMiB) << 20}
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
	if len(f.templates) > 0 {
		matched := false
		for _, id := range f.templateOrder {
			t := f.templates[id].manifest
			if t.Validate() == nil && runtimeIdentityForManifest(t) == identity {
				matched = true
				break
			}
		}
		if !matched {
			return errors.New("checkpoint runtime incompatible with receiver")
		}
		return f.verifyPinnedRuntime(identity)
	}
	local, err := f.runtimeIdentity()
	if err != nil {
		return err
	}
	if identity != local {
		return errors.New("checkpoint runtime incompatible with receiver")
	}
	return f.verifyPinnedRuntime(local)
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
	var zero CheckpointCapture
	dir := filepath.Join(f.Config().Home, "snapshots", snapshotID)
	if info, err := os.Lstat(filepath.Join(dir, "complete")); err != nil || !info.Mode().IsRegular() {
		return zero, nil, errors.New("Firecracker capture is not published")
	}
	d, encoded, err := readFCDescriptor(dir)
	if err != nil || d.SourceID != sourceID {
		return zero, nil, errors.New("Firecracker capture identity unavailable")
	}
	if templateID != "" && d.TemplateID != "" && d.TemplateID != templateID {
		return zero, nil, errors.New("Firecracker capture template mismatch")
	}
	compact, err := readFCHibernation(dir)
	if err != nil {
		return zero, nil, err
	}
	rawDir := dir
	if compact != nil {
		if !compact.matches(d) {
			return zero, nil, errors.New("Firecracker hibernation descriptor mismatch")
		}
		if err = compact.provePayloads(context.Background(), dir); err != nil {
			return zero, nil, err
		}
		rawDir = "" // the descriptor, not a raw file, carries disk geometry
	} else {
		for _, name := range fcCheckpointFiles {
			if !fcFileHasSize(filepath.Join(dir, name), d.Sizes[name]) {
				return zero, nil, errors.New("Firecracker capture member changed")
			}
		}
	}
	effectiveTemplate := templateID
	if effectiveTemplate == "" {
		effectiveTemplate = d.TemplateID
	}
	var runtime checkpointstore.RuntimeIdentity
	switch {
	case len(f.templates) == 0 || effectiveTemplate != "":
		t, terr := f.templateIdentityFor(effectiveTemplate)
		if terr != nil {
			return zero, nil, terr
		}
		runtime = runtimeIdentityForManifest(t)
		if expectedRuntime != nil && runtime != *expectedRuntime {
			return zero, nil, errors.New("Firecracker capture runtime mismatch")
		}
	case expectedRuntime != nil:
		if err = f.CheckpointCompatible(*expectedRuntime); err != nil {
			return zero, nil, err
		}
		runtime = *expectedRuntime
	default:
		resolved, rerr := f.resolveUntaggedDescriptorRuntime(d, rawDir)
		if rerr != nil {
			return zero, nil, rerr
		}
		runtime = resolved
	}
	if !d.matchesDisk(runtime.DiskSizeMB) {
		return zero, nil, errors.New("Firecracker capture disk size mismatch")
	}
	if rawDir != "" {
		if err = validateFCRootfs(rawDir, runtime.DiskSizeMB); err != nil {
			return zero, nil, err
		}
	}
	return fcEvidence(encoded, "platform-"+snapshotID+":capture", runtime), encoded, nil
}

// resolveUntaggedDescriptorRuntime binds a legacy capture/archive whose
// descriptor omits templateID to a multi-template node only when exactly one
// validated template matches raw disk geometry; zero or ambiguous matches fail
// closed.
func (f *Firecracker) resolveUntaggedDescriptorRuntime(d fcCheckpointDescriptor, dir string) (checkpointstore.RuntimeIdentity, error) {
	var matched checkpointstore.RuntimeIdentity
	matches := 0
	for _, id := range f.templateOrder {
		t := f.templates[id].manifest
		if t.Validate() != nil || !d.matchesDisk(t.DiskSizeMB) {
			continue
		}
		if dir != "" && validateFCRootfs(dir, t.DiskSizeMB) != nil {
			continue
		}
		matched = runtimeIdentityForManifest(t)
		matches++
	}
	switch matches {
	case 0:
		return checkpointstore.RuntimeIdentity{}, errors.New("Firecracker rootfs raw device length does not match diskSizeMB")
	case 1:
		return matched, nil
	default:
		return checkpointstore.RuntimeIdentity{}, errors.New("untagged Firecracker capture is ambiguous across multiple templates")
	}
}

func readFCDescriptor(dir string) (fcCheckpointDescriptor, []byte, error) {
	var d fcCheckpointDescriptor
	file, err := os.OpenFile(filepath.Join(dir, fcDescriptorName), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return d, nil, err
	}
	defer file.Close()
	encoded, err := io.ReadAll(io.LimitReader(file, 1<<16+1))
	if err != nil || len(encoded) > 1<<16 || json.Unmarshal(encoded, &d) != nil || !d.valid() {
		return d, nil, errors.New("Firecracker capture descriptor invalid")
	}
	return d, encoded, nil
}

func fcEvidence(descriptor []byte, reference string, runtime checkpointstore.RuntimeIdentity) CheckpointCapture {
	digest := digestBytes(descriptor)
	return CheckpointCapture{Reference: reference, NativeID: "snap_" + digest[:32], NativeDigest: "sha256:" + digest, Runtime: runtime}
}

func fcCheckpointGraph(evidence CheckpointCapture, capturedAt time.Time) CheckpointGraph {
	return CheckpointGraph{HeadID: evidence.NativeID, CapturedAt: capturedAt.UTC(), Members: []CheckpointMember{{ID: evidence.NativeID, Digest: evidence.NativeDigest, Name: "capture", Scope: "full"}}}
}

// ExportCheckpoint publishes only a complete, synced archive: interrupted exports
// remain at a private sibling .partial path and are replaced on the next attempt.
func (f *Firecracker) ExportCheckpoint(ctx context.Context, snapshot core.Snapshot, captured CheckpointCapture, destination string) error {
	id, err := fcSnapshotID(snapshot.EngineRef)
	if err != nil || captured.Reference != snapshot.EngineRef || !filepath.IsAbs(destination) || filepath.Clean(destination) != destination {
		return errors.New("invalid checkpoint export identity")
	}
	if err = existingPrivateDir(filepath.Dir(destination)); err != nil {
		return err
	}
	current, descriptor, err := f.fcCaptureEvidenceFor(snapshot.SourceID, "", id, &captured.Runtime)
	if err != nil || current != captured {
		return errors.New("captured artifact identity changed or unavailable")
	}
	if _, err = os.Lstat(destination); !os.IsNotExist(err) {
		return errors.New("checkpoint export destination already exists or unavailable")
	}
	dir := filepath.Join(f.Config().Home, "snapshots", id)
	compact, err := readFCHibernation(dir)
	if err != nil {
		return err
	}
	if compact != nil {
		base, err := compact.fcSnapshotBase.open(ctx, filepath.Join(filepath.Dir(dir), compact.BaseSnapshotID))
		if err != nil {
			return err
		}
		defer base.close()
		tmp, err := os.MkdirTemp(filepath.Dir(destination), ".fc-export-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		if err = compact.materialize(ctx, dir, base, fcMaterialization{memDir: tmp, rootfsDir: tmp}); err != nil {
			return err
		}
		dir = tmp
	}
	partial := destination + ".partial"
	if err = os.Remove(partial); err != nil && !os.IsNotExist(err) {
		return err
	}
	out, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return errors.New("checkpoint export destination unavailable")
	}
	defer out.Close()
	// Omit holes and zero pages before compression instead of encoding their
	// logical bytes. The plaintext descriptor permits bounded head inspection.
	if err = fcWriteArchiveDescriptor(out, descriptor); err != nil {
		return err
	}
	encoder, err := zstd.NewWriter(out, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(4))
	if err != nil {
		return err
	}
	defer encoder.Close()
	stream := bufio.NewWriterSize(encoder, fcArchiveBufferSize)
	if err = fcWriteUint64(stream, uint64(len(fcCheckpointFiles))); err != nil {
		return err
	}
	buffer := make([]byte, fcArchiveBufferSize)
	for _, name := range fcCheckpointFiles {
		file, err := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|unix.O_NOFOLLOW, 0)
		if err != nil {
			return errors.New("checkpoint export member unavailable")
		}
		info, statErr := file.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			file.Close()
			return errors.New("checkpoint export member unavailable")
		}
		err = fcWriteMember(ctx, stream, name, file, info.Size(), buffer)
		err = errors.Join(err, file.Close())
		if err != nil {
			return err
		}
	}
	if err = errors.Join(fcWriteUint64(stream, fcArchiveEnd), stream.Flush(), encoder.Close(), out.Sync()); err != nil {
		return errors.New("checkpoint export durability failed")
	}
	parent, err := os.Open(filepath.Dir(destination))
	if err != nil {
		return err
	}
	defer parent.Close()
	if again, _, err := f.fcCaptureEvidenceFor(snapshot.SourceID, "", id, &captured.Runtime); err != nil || again != captured {
		return errors.New("captured artifact changed during export")
	}
	if err = os.Rename(partial, destination); err != nil {
		return err
	}
	if err = parent.Sync(); err != nil {
		return err
	}
	return nil
}

// PrepareCheckpointArchive leaves the self-contained export in place and reads
// only its descriptor to prove the immutable captured head is unchanged.
func (f *Firecracker) PrepareCheckpointArchive(ctx context.Context, source *os.File, path string, evidence CheckpointCapture, maxArchiveBytes int64) error {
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
	graph, err := f.InspectCheckpointArchive(ctx, reader, evidence.Runtime)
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
	if templateID != "" {
		if err := f.TemplateCheckpointCompatible(templateID, identity); err != nil {
			return graph, err
		}
	} else {
		if err := f.CheckpointCompatible(identity); err != nil {
			return graph, err
		}
	}
	d, encoded, _, err := fcReadArchiveDescriptor(ctx, file)
	if err != nil {
		return graph, err
	}
	if d.TemplateID != "" {
		if templateID != "" && d.TemplateID != templateID {
			return graph, errors.New("checkpoint archive template does not match selected template")
		}
		if templateID == "" {
			if err := f.TemplateCheckpointCompatible(d.TemplateID, identity); err != nil {
				return graph, err
			}
		}
	} else if len(f.templates) > 1 {
		resolved, err := f.resolveUntaggedDescriptorRuntime(d, "")
		if err != nil {
			return graph, err
		}
		if resolved != identity {
			return graph, errors.New("checkpoint runtime incompatible with receiver template")
		}
	}
	if !d.matchesDisk(identity.DiskSizeMB) {
		return graph, errors.New("checkpoint rootfs raw device length does not match runtime geometry")
	}
	return fcCheckpointGraph(fcEvidence(encoded, "", identity), time.Unix(0, 0)), nil
}
