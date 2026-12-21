package worker

import (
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
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

var errColdBootFixture = errors.New("stop after reading the cold boot disk")

type fcCheckpointColdDriver struct {
	fcAbsentDriver
	bootDisks []string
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

func (d *fcCheckpointColdDriver) Boot(_ context.Context, _ string, _ firecracker.Machine, disk string, _ fcNetwork, _ RuntimeCPUPlacement) (fcRun, error) {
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
	return fcRun{}, errColdBootFixture
}

func TestFirecrackerColdCheckpointUsesOnlyAuthorizedDisk(t *testing.T) {
	ctx := t.Context()
	f, old := fcCheckpointFixture(t)
	capture := filepath.Join(f.Config().Home, "snapshots", old.ID)
	fcMust(t, os.Remove(filepath.Join(capture, fcDescriptorName)))
	fcMust(t, writeFCTemplateDescriptor(capture, old.SourceID, "original-template"))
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
	if _, err := f.RestoreCheckpointCold(ctx, i, core.Storage{}, snap, graph, checkpointstore.FidelityRootfs); !errors.Is(err, errColdBootFixture) {
		t.Fatalf("rootfs cold boot never reached driver: %v", err)
	}
	i.ID = "volumes-fork"
	snap.ID, snap.EngineRef = "p-volumes-only", "platform-p-volumes-only:capture"
	if _, err := f.RestoreCheckpointCold(ctx, i, core.Storage{}, snap, CheckpointGraph{}, checkpointstore.FidelityVolumesOnly); !errors.Is(err, errColdBootFixture) {
		t.Fatalf("volumes-only cold boot never reached driver: %v", err)
	}
	if len(driver.bootDisks) != 2 || driver.bootDisks[0] != "disk" || driver.bootDisks[1] != "\x00\x00\x00\x00" {
		t.Fatalf("cold boot used wrong disk: %q", driver.bootDisks)
	}
	fcMust(t, f.RemoveCheckpointGraph(ctx, imported, graph))
	fcMust(t, f.ProveCheckpointGraphAbsent(ctx, imported))
}
