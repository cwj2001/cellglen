package worker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

var errColdBootFixture = errors.New("stop after reading the cold boot disk")

type fcCheckpointColdDriver struct {
	fcAbsentDriver
	bootDisks []string
	bootArgs  []string
	onBoot    func()
}

func (d *fcCheckpointColdDriver) CloneRootfs(_ context.Context, src, dst string, _ firecracker.VerifiedRootfs) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}

func (d *fcCheckpointColdDriver) Boot(_ context.Context, _ string, _ firecracker.Machine, disk string, _ fcNetwork, _ RuntimeCPUPlacement, bootArgs string) (fcRun, error) {
	file, err := os.Open(disk)
	if err != nil {
		return fcRun{}, err
	}
	defer file.Close()
	var prefix [4]byte
	if _, err = io.ReadFull(file, prefix[:]); err != nil {
		return fcRun{}, err
	}
	d.bootDisks = append(d.bootDisks, string(prefix[:]))
	d.bootArgs = append(d.bootArgs, bootArgs)
	if d.onBoot != nil {
		d.onBoot()
	}
	return fcRun{}, errColdBootFixture
}

func TestFirecrackerHistoricalCheckpointRefusesMemoryRestore(t *testing.T) {
	ctx := t.Context()
	f, source := fcCheckpointFixture(t)
	fcMust(t, f.CheckMemoryRestore(source.ID))
	legacy := fcAddRetiredCheckpointHooks(t, f, source.ID)
	fcAssertRetiredCheckpointHooksRefused(t, f.CheckMemoryRestore(source.ID))
	evidence, archive := fcExport(t, f, source)
	graph, err := f.InspectCheckpointArchive(ctx, openArchive(t, archive), evidence.Runtime)
	fcMust(t, err)
	sha, err := fileSHA256Hex(archive)
	fcMust(t, err)
	const imported = "p-imported"
	fence, err := NewCheckpointImportFence(imported, f.w.resources.Identity(), f.Config().Home, sha, graph)
	fcMust(t, err)
	file, err := os.Open(archive)
	fcMust(t, err)
	defer file.Close()
	fcMust(t, f.ImportCheckpoint(ctx, file, imported, graph, fence))
	fcMust(t, f.ProveCheckpointGraph(ctx, imported, graph))
	if encoded := fcBytes(t, filepath.Join(f.Config().Home, "snapshots", imported, fcDescriptorName)); !bytes.Equal(encoded, legacy) {
		t.Fatal("import changed the historical descriptor")
	}

	driver := &fcAbsentDriver{}
	f.driver = driver
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	fcMust(t, err)
	i := core.Instance{
		ID: "fork", TemplateID: "receiver-template", StorageMode: "none", Egress: policy, AccessToken: strings.Repeat("a", 64),
		CPUCount: evidence.Runtime.CPUCount, MemoryMB: evidence.Runtime.MemoryMB, DiskSizeMB: evidence.Runtime.DiskSizeMB,
		Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24983}},
	}
	source.AccessToken, source.StorageMode, source.Egress = strings.Repeat("b", 64), i.StorageMode, i.Egress
	before := f.w.resources.Status()
	for _, kind := range []string{"local", "imported"} {
		t.Run(kind, func(t *testing.T) {
			snap := source
			var err error
			if kind == "local" {
				_, err = f.Restore(ctx, i, core.Storage{}, snap)
			} else {
				snap.ID, snap.EngineRef = imported, "platform-"+imported+":capture"
				_, err = f.RestoreCheckpoint(ctx, i, core.Storage{}, snap, evidence.Runtime)
			}
			fcAssertRetiredCheckpointHooksRefused(t, err)
			if after := f.w.resources.Status(); after.CommittedMemoryBytes != before.CommittedMemoryBytes || after.ClaimedCPU != before.ClaimedCPU || driver.aliveChecks != 0 || driver.kills != 0 {
				t.Fatalf("refused %s restore reached resource admission or native custody", kind)
			}
			for _, path := range []string{f.vmDir(i.ID), f.netPath(i.ID), f.materializedSnapshotDir(i.ID)} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatalf("refused %s restore changed %s: %v", kind, path, err)
				}
			}
		})
	}
}

func TestFirecrackerColdCheckpointUsesOnlyAuthorizedDisk(t *testing.T) {
	t.Run("OCI disk and legacy template", func(t *testing.T) {
		testFirecrackerColdCheckpointDisk(t, fctemplate.OCIInit, "", fctemplate.OCIBootArgs, fctemplate.BootArgs)
	})
	t.Run("legacy disk and OCI template", func(t *testing.T) {
		testFirecrackerColdCheckpointDisk(t, "", fctemplate.OCIInit, fctemplate.BootArgs, fctemplate.OCIBootArgs)
	})
}

func testFirecrackerColdCheckpointDisk(t *testing.T, sourceInit, targetInit, rootfsArgs, volumesArgs string) {
	t.Helper()
	ctx := t.Context()
	f, old := fcCheckpointFixture(t)
	f.validatedTemplate.Init = targetInit
	capture := filepath.Join(f.Config().Home, "snapshots", old.ID)
	fcMust(t, os.Remove(filepath.Join(capture, fcDescriptorName)))
	fcMust(t, (fcCheckpointDescriptor{SourceID: old.SourceID, TemplateID: "original-template", Init: sourceInit}).write(capture))
	fcAddRetiredCheckpointHooks(t, f, old.ID)
	evidence, archive := fcExport(t, f, old)
	foreign := evidence.Runtime
	foreign.EngineSHA256 = strings.Repeat("9", 64)
	if f.CheckpointCompatible(foreign) == nil {
		t.Fatal("fixture must be incompatible for memory restore")
	}
	graph, err := f.InspectRootfsCheckpointArchive(ctx, old.SourceID, "original-template", openArchive(t, archive), foreign)
	fcMust(t, err)
	sha, err := fileSHA256Hex(archive)
	fcMust(t, err)
	const imported = "p-rootfs-only"
	fence, err := NewCheckpointImportFence(imported, f.w.resources.Identity(), f.Config().Home, sha, graph)
	fcMust(t, err)
	file, err := os.Open(archive)
	fcMust(t, err)
	defer file.Close()
	fcMust(t, f.ImportRootfsCheckpoint(ctx, nil, file, imported, graph, fence, foreign))
	fcMust(t, f.ProveCheckpointGraph(ctx, imported, graph))
	full := fcCheckpointGraph(evidence, graph.CapturedAt)
	if f.ProveCheckpointGraph(ctx, imported, full) == nil {
		t.Fatal("a rootfs-only graph was accepted as a resumable memory artifact")
	}

	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	fcMust(t, err)
	bin := t.TempDir()
	fcStartupNetwork(t, bin, policy)
	f.w.config.Helper = filepath.Join(bin, "helper")
	for _, dir := range []string{"networks", "vms"} {
		fcMust(t, os.MkdirAll(filepath.Join(f.Config().Home, dir), 0700))
	}
	driver := &fcCheckpointColdDriver{}
	f.driver = driver
	i := core.Instance{
		ID: "rootfs-fork", TemplateID: "receiver-template", StorageMode: "none", Egress: policy, AccessToken: strings.Repeat("a", 64),
		CPUCount: foreign.CPUCount, MemoryMB: foreign.MemoryMB, DiskSizeMB: foreign.DiskSizeMB,
		Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24983}},
	}
	snap := core.Snapshot{ID: imported, EngineRef: "platform-" + imported + ":capture", SourceID: old.SourceID, AccessToken: strings.Repeat("b", 64), StorageMode: "none", Egress: policy}
	driver.onBoot = func() {
		// Read booted rootfs identity from durable VM custody, as a later
		// capture would after the worker lost its in-memory VM state.
		restarted := &Firecracker{w: &Worker{config: f.Config()}, validatedTemplate: f.validatedTemplate}
		dir := t.TempDir()
		fcMust(t, restarted.writeCaptureDescriptor(dir, i, map[string]int64{
			"rootfs.ext4": int64(i.DiskSizeMB) * fctemplate.MiB, "snapshot.mem": 1, "snapshot.state": 1,
		}))
		d, _, err := readFCDescriptor(dir)
		fcMust(t, err)
		if d.Init != sourceInit {
			t.Fatalf("recapture init = %q, want %q from the booted rootfs", d.Init, sourceInit)
		}
	}
	if _, err := f.RestoreCheckpointCold(ctx, i, core.Storage{}, snap, graph, checkpointstore.FidelityRootfs); !errors.Is(err, errColdBootFixture) {
		t.Fatalf("rootfs cold boot never reached driver: %v", err)
	}
	driver.onBoot = nil
	i.ID = "volumes-fork"
	snap.ID, snap.EngineRef = "p-volumes-only", "platform-p-volumes-only:capture"
	if _, err := f.RestoreCheckpointCold(ctx, i, core.Storage{}, snap, CheckpointGraph{}, checkpointstore.FidelityVolumesOnly); !errors.Is(err, errColdBootFixture) {
		t.Fatalf("volumes-only cold boot never reached driver: %v", err)
	}
	if len(driver.bootDisks) != 2 || driver.bootDisks[0] != "disk" || driver.bootDisks[1] != "\x00\x00\x00\x00" {
		t.Fatalf("cold boot used wrong disk: %q", driver.bootDisks)
	}
	if len(driver.bootArgs) != 2 || driver.bootArgs[0] != rootfsArgs || driver.bootArgs[1] != volumesArgs {
		t.Fatalf("cold boot args = %q, want rootfs %q and volumes-only %q", driver.bootArgs, rootfsArgs, volumesArgs)
	}
	fcMust(t, f.RemoveCheckpointGraph(ctx, imported, graph))
	fcMust(t, f.ProveCheckpointGraphAbsent(ctx, imported))
}
