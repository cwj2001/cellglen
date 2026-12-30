package nodeagent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/sys/unix"
)

type staticDiskObservationSource struct {
	mu  sync.Mutex
	obs worker.ResourceObservation
}

func (s *staticDiskObservationSource) Observe(now time.Time) (worker.ResourceObservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.obs
	if out.Disk != nil {
		d := *out.Disk
		out.Disk = &d
	}
	out.CPUTime = now
	return out, nil
}

func TestNodeAgentDiskQuotaDiagnosticsAndPlacementProjection(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(base, "agent-state")
	resDir := filepath.Join(base, "resources")

	diskCfg := &worker.DiskQuotaConfig{
		Root:                  base,
		PoolBytes:             2 << 30,
		HeadroomBytes:         512 << 20,
		RecoveryReserveBytes:  512 << 20,
		InodePool:             128,
		HeadroomInodes:        100,
		RecoveryReserveInodes: 100,
		MaxSandboxDiskBytes:   1 << 30,
		MaxSandboxInodes:      65536,
		PerSandboxHostInodes:  64,
		CacheBudgetBytes:      1 << 30,
		CacheBudgetInodes:     64,
	}
	src := &staticDiskObservationSource{
		obs: worker.ResourceObservation{
			CPUCount:             4,
			BusyTicks:            0,
			MemoryTotalBytes:     16 << 30,
			MemoryAvailableBytes: 12 << 30,
			Disk: &worker.DiskObservation{
				TotalBytes:       20 << 30,
				AvailableBytes:   10 << 30,
				TotalInodes:      100000,
				FreeInodes:       50000,
				SameFS:           true,
				StateTotalBytes:  20 << 30,
				StateAvailBytes:  10 << 30,
				StateTotalInodes: 100000,
				StateFreeInodes:  50000,
			},
		},
	}
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir:        resDir,
		MemoryPolicy:    worker.Guaranteed,
		MemoryPoolBytes: 4 << 30,
		Disk:            diskCfg,
	}, src)
	if err != nil {
		t.Fatal(err)
	}
	defer resources.Close()

	// Wait for 2nd CPU sample so resource frame is available.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if resources.ObserveCapacity(context.Background()).Availability == "available" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	eng := &stateEngine{
		cfg:       worker.Config{Home: home, CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, OperationTimeoutSeconds: 5},
		live:      map[string]core.Instance{},
		artifacts: map[string]core.Instance{},
	}
	cfg := Config{
		ID:         "disk-node",
		StateDir:   stateDir,
		ClusterID:  "cluster-disk",
		TemplateID: "tpl-disk",
		Worker:     eng.cfg,
		PortMin:    20000,
		PortMax:    20010,
	}
	svc, err := NewLocal(cfg, eng, resources)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	// 1. Diagnostics summary must pass ValidateDiagnosticResult, report Disk != nil,
	// omit "disk" from Unsupported, and render valid Prometheus metrics with bound="disk"} 1.
	diagSvc := svc.(DiagnosticService)
	summary, err := diagSvc.Diagnostics(context.Background(), diagnostics.Query{Kind: "summary"})
	if err != nil {
		t.Fatalf("Diagnostics summary failed: %v", err)
	}
	if summary.Availability != "available" || summary.Capacity == nil || summary.Capacity.Disk == nil {
		t.Fatalf("expected available disk capacity summary: %+v", summary)
	}
	if !reflect.DeepEqual(summary.Capacity.Unsupported, []string{"io", "processes", "file_descriptors", "network"}) {
		t.Fatalf("unexpected unsupported domains: %v", summary.Capacity.Unsupported)
	}
	if summary.Capacity.Disk.PoolBytes != 2<<30 || summary.Capacity.Disk.AvailableBytes != 2<<30 || summary.Capacity.Disk.InodePool != 128 || summary.Capacity.Disk.AvailableInodes != 128 {
		t.Fatalf("unexpected disk summary values: %+v", summary.Capacity.Disk)
	}
	if _, err := diagnostics.RenderMetrics(summary); err != nil {
		t.Fatalf("RenderMetrics failed on live disk-quota summary: %v", err)
	}

	// 2. Routine Info must expose validated Placement.Capacity.Values.Disk and Accepting=true.
	info, err := svc.Info(context.Background())
	if err != nil {
		t.Fatalf("Info failed: %v", err)
	}
	if !info.Heartbeat.Accepting {
		t.Fatalf("healthy disk-quota node was not accepting: %+v", info.Heartbeat)
	}
	if info.Placement == nil || info.Placement.Capacity == nil || info.Placement.Capacity.Values == nil || info.Placement.Capacity.Values.Disk == nil {
		t.Fatalf("placement projection missing disk capacity: %+v", info.Placement)
	}
	if *info.Placement.Capacity.Values.Disk.AvailableBytes != 2<<30 || *info.Placement.Capacity.Values.Disk.AvailableInodes != 128 {
		t.Fatalf("unexpected placement disk values: %+v", info.Placement.Capacity.Values.Disk)
	}

	// 3. Exhaust disk pool -> Info.Heartbeat.Accepting must turn false cleanly.
	c1, err := resources.AcquireWithDisk(context.Background(), "fill-1", home, 500, 512<<20, 1<<30, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Finish(false, false)
	c2, err := resources.AcquireWithDisk(context.Background(), "fill-2", home, 500, 512<<20, 1<<30, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Finish(false, false)

	fullInfo, err := svc.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if fullInfo.Heartbeat.Accepting {
		t.Fatal("disk-exhausted node still advertised Heartbeat.Accepting=true")
	}
	if *fullInfo.Placement.Capacity.Values.Disk.AvailableBytes != 0 || *fullInfo.Placement.Capacity.Values.Disk.AvailableInodes != 0 {
		t.Fatalf("disk-exhausted placement did not show zero available bytes/inodes: %+v", fullInfo.Placement.Capacity.Values.Disk)
	}

	// 4. ValidatePlacementInfo rejects tampered PlacementDiskCapacity fields.
	bad := info
	badDisk := *info.Placement.Capacity.Values.Disk
	tooBig := int64(3 << 30)
	badDisk.AvailableBytes = &tooBig
	badValues := *info.Placement.Capacity.Values
	badValues.Disk = &badDisk
	badCap := *info.Placement.Capacity
	badCap.Values = &badValues
	badPlacement := *info.Placement
	badPlacement.Capacity = &badCap
	bad.Placement = &badPlacement
	if err := ValidatePlacementInfo(bad); err == nil {
		t.Fatal("ValidatePlacementInfo accepted AvailableBytes > PoolBytes - CommittedBytes")
	}

	// 5. Simulate backing FS shrink -> Diagnostics summary returns partial with disk_limit_shrank
	// and passes ValidateDiagnosticResult.
	src.mu.Lock()
	src.obs.Disk.TotalBytes = diskCfg.PoolBytes + diskCfg.CacheBudgetBytes + diskCfg.HeadroomBytes + diskCfg.RecoveryReserveBytes - 1
	src.obs.Disk.AvailableBytes = src.obs.Disk.TotalBytes
	src.mu.Unlock()
	shrinkDeadline := time.Now().Add(3 * time.Second)
	var shrunkSummary diagnostics.Node
	for time.Now().Before(shrinkDeadline) {
		shrunkSummary, err = diagSvc.Diagnostics(context.Background(), diagnostics.Query{Kind: "summary"})
		if err == nil && shrunkSummary.ReasonCode == "disk_limit_shrank" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil || shrunkSummary.Availability != "partial" || shrunkSummary.ReasonCode != "disk_limit_shrank" || shrunkSummary.Capacity == nil || shrunkSummary.Capacity.Disk == nil {
		t.Fatalf("expected validated partial disk_limit_shrank summary: summary=%+v err=%v", shrunkSummary, err)
	}
}

func openDiskCheckpointTestAgent(t *testing.T, base string, maxArchiveBytes int64) (*Agent, *checkpointModel, *worker.NodeResources, *nodeCheckpointS3) {
	t.Helper()
	cfg, eng, resources, store := diskCheckpointTestConfig(t, base, maxArchiveBytes)
	svc, err := NewLocal(cfg, eng, resources)
	mustOK(t, err)
	t.Cleanup(func() { svc.Close() })
	return svc.(*Agent), eng, resources, store
}

func diskCheckpointTestConfig(t *testing.T, base string, maxArchiveBytes int64) (Config, *checkpointModel, *worker.NodeResources, *nodeCheckpointS3) {
	t.Helper()
	store := checkpointS3(t)
	store.config.MaxArchiveBytes = maxArchiveBytes
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	diskCfg := &worker.DiskQuotaConfig{
		Root:                  base,
		PoolBytes:             2 << 30,
		HeadroomBytes:         512 << 20,
		RecoveryReserveBytes:  512 << 20,
		InodePool:             256,
		HeadroomInodes:        100,
		RecoveryReserveInodes: 100,
		MaxSandboxDiskBytes:   1 << 30,
		MaxSandboxInodes:      65536,
		PerSandboxHostInodes:  64,
		CacheBudgetBytes:      1 << 30,
		CacheBudgetInodes:     64,
	}
	src := &staticDiskObservationSource{
		obs: worker.ResourceObservation{
			CPUCount:             4,
			BusyTicks:            0,
			MemoryTotalBytes:     16 << 30,
			MemoryAvailableBytes: 12 << 30,
			Disk: &worker.DiskObservation{
				TotalBytes:       20 << 30,
				AvailableBytes:   10 << 30,
				TotalInodes:      100000,
				FreeInodes:       50000,
				SameFS:           true,
				StateTotalBytes:  20 << 30,
				StateAvailBytes:  10 << 30,
				StateTotalInodes: 100000,
				StateFreeInodes:  50000,
			},
		},
	}
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir:        filepath.Join(base, "resources"),
		MemoryPolicy:    worker.Guaranteed,
		MemoryPoolBytes: 4 << 30,
		Disk:            diskCfg,
	}, src)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if resources.ObserveCapacity(context.Background()).Availability == "available" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	eng := newCheckpointModel(&stateEngine{
		cfg:       worker.Config{Home: home, CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, OperationTimeoutSeconds: 5},
		live:      map[string]core.Instance{},
		artifacts: map[string]core.Instance{},
	})
	cfg := Config{
		ID:              "disk-cp-node",
		StateDir:        filepath.Join(base, "agent-state"),
		ClusterID:       "cluster-disk-cp",
		TemplateID:      "tpl-disk",
		Worker:          eng.cfg,
		CheckpointStore: &store.config,
		PortMin:         20100,
		PortMax:         20120,
	}
	return cfg, eng, resources, store
}

type oversizedExportBackend struct {
	checkpointBackend
	size int
}

func (b *oversizedExportBackend) ExportCheckpoint(_ context.Context, _ core.Snapshot, _ worker.CheckpointCapture, destination string) error {
	return os.WriteFile(destination, make([]byte, b.size), 0600)
}

func TestCheckpointExportRefusalAndResidualPartialCleanupCustody(t *testing.T) {
	base := t.TempDir()
	const maxArchiveBytes = 4096
	agent, eng, resources, store := openDiskCheckpointTestAgent(t, base, maxArchiveBytes)
	ctx := context.Background()

	// Seed a ready sandbox & snapshot through the model engine so ExportCheckpoint/PrepareCheckpointArchive work end-to-end.
	capturedEgress, err := egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	snapID := "snap-disk-1"
	sourceID := "sb-disk-1"
	owner := agent.owner(1)
	inst := core.Instance{
		ID: sourceID, Owner: owner, AccessToken: strings.Repeat("a", 32),
		StorageMode: "none", TemplateID: "tpl-disk", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024,
		Egress: capturedEgress,
		Ports:  []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 20100}},
	}
	eng.mu.Lock()
	eng.live[sourceID] = inst
	eng.mu.Unlock()
	ev, err := eng.CaptureCheckpoint(ctx, inst, snapID)
	if err != nil {
		t.Fatal(err)
	}
	snap := core.Snapshot{
		ID: snapID, SourceID: sourceID, EngineRef: ev.Reference, Egress: capturedEgress,
		AccessToken: inst.AccessToken, StorageMode: "none", Owner: owner, CreatedAt: time.Now().UTC(), State: "ready",
	}
	spec := checkpointstore.ForkSpec{
		Egress: &capturedEgress, SourceID: sourceID, Origin: owner, AccessToken: snap.AccessToken,
		StorageMode: "none", TemplateID: "tpl-disk", Runtime: ev.Runtime, Version: 4, GuestPorts: []int{core.EnvdPort},
	}
	tx, err := agent.journal.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err = putBinding(tx, snapID, "snapshot", snapshotWire(snap), nil, "ready"); err != nil {
		t.Fatal(err)
	}
	if err = putCapturedCheckpoint(tx, snapID, capturedCheckpoint{Evidence: ev, Spec: spec}); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// 1. Terminal checkpoint_too_large refusal must clean up archive+dir and release staging cache (no permanent leak).
	qLarge := command{Operation: "checkpointPublish", ID: snapID, Key: "publish:too-large"}
	resp := agent.publishCheckpoint(ctx, qLarge, &oversizedExportBackend{checkpointBackend: eng, size: maxArchiveBytes + 512})
	if resp.Code != "checkpoint_too_large" || resp.Pending {
		t.Fatalf("expected terminal checkpoint_too_large refusal, got %+v", resp)
	}
	if st := resources.Status(); st.CommittedCacheBytes != 0 || st.CommittedCacheInodes != 0 {
		t.Fatalf("checkpoint_too_large leaked staging cache reservation: %+v", st)
	}
	if retained, err := resources.HasResponsibility(); err != nil || retained {
		t.Fatalf("checkpoint_too_large left HasResponsibility=%t err=%v", retained, err)
	}

	// 2. Terminal Publish refusal (ErrConflict) must clean up archive+dir and release staging cache.
	qConflict := command{Operation: "checkpointPublish", ID: snapID, Key: "publish:conflict"}
	pubID := "c" + digestPayload([]byte(agent.cfg.ID+"\x00"+agent.Incarnation()+"\x00"+qConflict.Key))
	store.mu.Lock()
	store.objects[store.config.Prefix+"/v1/manifests/"+pubID] = []byte(`{"version":1,"id":"` + pubID + `","runtime":{"architecture":"x86_64","format":"firecracker.checkpoint/2","engineSHA256":"` + strings.Repeat("1", 64) + `","firmwareSHA256":"` + strings.Repeat("2", 64) + `","envdSHA256":"` + strings.Repeat("3", 64) + `","cpuCount":1,"memoryMB":512,"diskSizeMB":1024,"ramBytes":536870912},"archive":{"sha256":"` + strings.Repeat("f", 64) + `","bytes":10},"spec":{"sha256":"` + strings.Repeat("e", 64) + `","bytes":10}}`)
	store.mu.Unlock()
	resp = agent.publishCheckpoint(ctx, qConflict, eng)
	if resp.Code != "checkpoint_conflict" || resp.Pending {
		t.Fatalf("expected terminal checkpoint_conflict refusal, got %+v", resp)
	}
	if st := resources.Status(); st.CommittedCacheBytes != 0 || st.CommittedCacheInodes != 0 {
		t.Fatalf("checkpoint_conflict leaked staging cache reservation: %+v", st)
	}

	// 3. projectCheckpointReceipt must NOT release staging cache when an unexpected residual file prevents directory removal,
	// and MUST release once residual files and .partial files are removed.
	dir := filepath.Join(agent.cfg.StateDir, "checkpoint-exports", "residual-check")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(dir, "archive.fc")
	strayPath := filepath.Join(dir, "unexpected-residual")
	if err := os.WriteFile(archivePath, []byte("archive"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(strayPath, []byte("stray"), 0600); err != nil {
		t.Fatal(err)
	}
	claim, err := resources.ReserveCache(ctx, "staging-export:pub-residual", worker.DiskCacheStaging, agent.cfg.Worker.Home, maxArchiveBytes, worker.DefaultStagingHostInodes)
	if err != nil {
		t.Fatal(err)
	}
	if err = claim.Commit(7, 2); err != nil {
		t.Fatal(err)
	}
	qRes := command{Operation: "checkpointPublish", ID: snapID, Key: "publish:residual"}
	rec := checkpointPublication{ID: "pub-residual", SnapshotID: snapID, Owner: owner, ArchivePath: archivePath, Receipt: checkpointstore.Receipt{Version: 1, ID: "pub-residual", ManifestSHA256: strings.Repeat("a", 64)}}
	encoded, _ := json.Marshal(rec)
	if _, err := agent.journal.db.Exec("INSERT INTO checkpoint_publications VALUES(?,?,'delivery',?)", qRes.Key, digest(qRes), encoded); err != nil {
		t.Fatal(err)
	}
	agent.projectCheckpointReceipt(ctx, qRes, rec)
	if st := resources.Status(); st.CommittedCacheBytes != maxArchiveBytes {
		t.Fatalf("projectCheckpointReceipt released cache prematurely despite non-empty export dir: %+v", st)
	}
	if retained, err := resources.HasResponsibility(); err != nil || !retained {
		t.Fatalf("residual export dir did not retain UNKNOWN responsibility: retained=%t err=%v", retained, err)
	}

	// Remove stray file, plant a .partial file from an interrupted export -> cleanupExportStaging removes .partial + dir and releases cleanly!
	if err := os.Remove(strayPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archivePath+".partial", []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	agent.cleanupExportStaging(rec)
	if _, statErr := os.Lstat(dir); !os.IsNotExist(statErr) {
		t.Fatalf("cleanupExportStaging left export dir behind: %v", statErr)
	}
	if st := resources.Status(); st.CommittedCacheBytes != 0 || st.CommittedCacheInodes != 0 {
		t.Fatalf("cleanupExportStaging did not release staging cache after dir removal: %+v", st)
	}
	if retained, err := resources.HasResponsibility(); err != nil || retained {
		t.Fatalf("cleaned export dir still retained responsibility: retained=%t err=%v", retained, err)
	}
}

func TestNodeAgentDiskQuotaRejectsUnprotectedCheckpointStateDir(t *testing.T) {
	base := t.TempDir()
	store := checkpointS3(t)
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	diskCfg := &worker.DiskQuotaConfig{
		Root:                  base,
		PoolBytes:             2 << 30,
		HeadroomBytes:         512 << 20,
		RecoveryReserveBytes:  512 << 20,
		InodePool:             256,
		HeadroomInodes:        100,
		RecoveryReserveInodes: 100,
		MaxSandboxDiskBytes:   1 << 30,
		MaxSandboxInodes:      65536,
		PerSandboxHostInodes:  64,
		CacheBudgetBytes:      1 << 30,
		CacheBudgetInodes:     64,
	}
	src := &staticDiskObservationSource{
		obs: worker.ResourceObservation{
			CPUCount: 4, MemoryTotalBytes: 16 << 30, MemoryAvailableBytes: 12 << 30,
			Disk: &worker.DiskObservation{TotalBytes: 20 << 30, AvailableBytes: 10 << 30, TotalInodes: 100000, FreeInodes: 50000, SameFS: true},
		},
	}
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir:        filepath.Join(base, "resources"),
		MemoryPolicy:    worker.Guaranteed,
		MemoryPoolBytes: 4 << 30,
		Disk:            diskCfg,
	}, src)
	if err != nil {
		t.Fatal(err)
	}
	defer resources.Close()

	// Always verify unsupported FS fails closed on VerifyStoragePath.
	if err := resources.VerifyStoragePath("/proc"); err == nil {
		t.Fatal("VerifyStoragePath accepted /proc")
	}

	// On standard Linux (where /dev/shm is a distinct tmpfs mount from t.TempDir()),
	// verify NewLocal rejects a separate-mount StateDir when CheckpointStore is enabled.
	var stBase, stShm unix.Stat_t
	if unix.Stat(base, &stBase) == nil && unix.Stat("/dev/shm", &stShm) == nil && stBase.Dev != stShm.Dev {
		shmState, mkErr := os.MkdirTemp("/dev/shm", "cg-disk-statedir-*")
		if mkErr == nil {
			t.Cleanup(func() { _ = os.RemoveAll(shmState) })
			if err := os.Chmod(shmState, 0700); err != nil {
				t.Fatal(err)
			}
			eng := &stateEngine{cfg: worker.Config{Home: home, CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, OperationTimeoutSeconds: 5}, live: map[string]core.Instance{}, artifacts: map[string]core.Instance{}}
			cfg := Config{
				ID: "disk-cross-mount", StateDir: shmState, ClusterID: "cluster-x", TemplateID: "tpl",
				Worker: eng.cfg, CheckpointStore: &store.config, PortMin: 20200, PortMax: 20210,
			}
			svc, err := NewLocal(cfg, eng, resources)
			if err == nil {
				svc.Close()
				t.Fatal("NewLocal accepted separate-mount checkpoint StateDir")
			}
			if !strings.Contains(err.Error(), "nodeResources.disk.root") {
				t.Fatalf("NewLocal failed with unexpected error on separate-mount checkpoint StateDir: %v", err)
			}
		}
	}
}

func TestConcurrentCheckpointDownloadFailureReleasesOwnStagingClaim(t *testing.T) {
	base := t.TempDir()
	agent, eng, resources, store := openDiskCheckpointTestAgent(t, base, 64<<10)
	ctx := context.Background()

	// Publish a genuine canonical checkpoint so Inspect (HEAD) succeeds and
	// Materialize (GET) exercises ReserveCache + archive write before failing on corrupt bytes.
	runtime := checkpointstore.RuntimeIdentity{
		Architecture: "x86_64", Format: "firecracker.checkpoint/2",
		EngineSHA256: strings.Repeat("1", 64), FirmwareSHA256: strings.Repeat("2", 64),
		EnvdSHA256: digestPayload([]byte("captured model envd executable")),
		CPUCount:   1, MemoryMB: 512, DiskSizeMB: 1024, RAMBytes: 512 << 20,
	}
	spec := checkpointstore.ForkSpec{
		SourceID: "sb-src", Origin: agent.owner(1), AccessToken: strings.Repeat("b", 32),
		StorageMode: "none", TemplateID: "tpl-disk", Runtime: runtime, Version: 3, GuestPorts: []int{core.EnvdPort},
	}
	srcArchive := filepath.Join(base, "good.archive")
	payload := []byte(strings.Repeat("A", 256))
	if err := os.WriteFile(srcArchive, payload, 0600); err != nil {
		t.Fatal(err)
	}
	receipt, err := agent.checkpoints.Publish(ctx, "cp-corrupt-archive", srcArchive, spec)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt the stored archive bytes while keeping the exact byte length so
	// Inspect's HEAD succeeds and Materialize's GET fails with ErrCorrupt.
	archiveKey := store.config.Prefix + "/v1/archives/" + digestPayload(payload)
	store.mu.Lock()
	store.objects[archiveKey] = []byte(strings.Repeat("B", len(payload)))
	store.mu.Unlock()

	// Simulate an unrelated concurrent download active in checkpoint-downloads/.
	otherDownload := filepath.Join(agent.cfg.StateDir, "checkpoint-downloads", "dl-other-active")
	if err := os.MkdirAll(otherDownload, 0700); err != nil {
		t.Fatal(err)
	}
	otherFile := filepath.Join(otherDownload, "in-flight.tmp")
	if err := os.WriteFile(otherFile, []byte("active"), 0600); err != nil {
		t.Fatal(err)
	}

	targetID, err := core.ExecutionIDForOperation(agent.routeTag, false, "op-dl-1")
	if err != nil {
		t.Fatal(err)
	}
	req := &CreateRequest{ID: targetID, OperationID: "op-dl-1", TemplateID: "tpl-disk", StorageMode: "none", TimeoutSeconds: 60}
	q := command{Operation: "checkpointRestore", Key: "restore:op-dl-1", Create: req, Checkpoint: &receipt}

	resp := agent.restoreCheckpointOperation(ctx, q, eng)
	if resp.Code != "checkpoint_corrupt" {
		t.Fatalf("expected checkpoint_corrupt after Materialize digest failure, got %+v", resp)
	}
	store.mu.Lock()
	getsAfterFirst := store.archiveGets
	store.mu.Unlock()
	if getsAfterFirst < 1 {
		t.Fatal("restoreCheckpointOperation did not reach Materialize archive GET")
	}
	// Concurrent download file must be untouched, and this failed download's staging claim must be released (not stuck UNKNOWN!).
	if _, err := os.Stat(otherFile); err != nil {
		t.Fatalf("concurrent download file was disturbed: %v", err)
	}
	if st := resources.Status(); st.CommittedCacheBytes != 0 || st.CommittedCacheInodes != 0 {
		t.Fatalf("failed download leaked or pinned staging claim due to sibling download: %+v", st)
	}
	// Retrying the same artifactID must reach Materialize again rather than failing with node_capacity from a stale unknown claim.
	retry := agent.restoreCheckpointOperation(ctx, q, eng)
	if retry.Code != "checkpoint_corrupt" {
		t.Fatalf("retry after concurrent download failure was blocked: %+v", retry)
	}
	store.mu.Lock()
	getsAfterRetry := store.archiveGets
	store.mu.Unlock()
	if getsAfterRetry <= getsAfterFirst {
		t.Fatal("retry did not re-enter Materialize")
	}
}

func TestMultiTemplateNodeAgentAnyReadyTemplateFitsFiltersByDisk(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	// Pool fits 96 MiB total private disk; templates require 16 MiB (small) and 64 MiB (large).
	diskCfg := &worker.DiskQuotaConfig{
		Root:                  base,
		PoolBytes:             96 << 20,
		HeadroomBytes:         64 << 20,
		RecoveryReserveBytes:  64 << 20,
		InodePool:             256,
		HeadroomInodes:        100,
		RecoveryReserveInodes: 100,
		MaxSandboxDiskBytes:   64 << 20,
		MaxSandboxInodes:      65536,
		PerSandboxHostInodes:  64,
		CacheBudgetBytes:      64 << 20,
		CacheBudgetInodes:     64,
	}
	src := &staticDiskObservationSource{
		obs: worker.ResourceObservation{
			CPUCount:             8,
			MemoryTotalBytes:     16 << 30,
			MemoryAvailableBytes: 12 << 30,
			Disk: &worker.DiskObservation{
				TotalBytes:     10 << 30,
				AvailableBytes: 5 << 30,
				TotalInodes:    100000,
				FreeInodes:     50000,
				SameFS:         true,
			},
		},
	}
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir:        filepath.Join(base, "resources"),
		MemoryPolicy:    worker.Guaranteed,
		MemoryPoolBytes: 4 << 30,
		Disk:            diskCfg,
	}, src)
	if err != nil {
		t.Fatal(err)
	}
	defer resources.Close()

	// Wait for 2nd CPU delta sample so the resource observation frame is available.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if resources.ObserveCapacity(context.Background()).Availability == "available" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if obs := resources.ObserveCapacity(context.Background()); obs.Availability != "available" {
		t.Fatalf("node resources never became available: %+v", obs)
	}

	workerCfg := worker.Config{
		Home:                    home,
		CPUCount:                1,
		MemoryMB:                128,
		DiskSizeMB:              16,
		OperationTimeoutSeconds: 5,
		Templates: []worker.TemplateConfig{
			{ID: "large", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 64},
			{ID: "small", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 16},
		},
	}
	eng := &catalogStateEngine{
		stateEngine: &stateEngine{cfg: workerCfg, live: map[string]core.Instance{}, artifacts: map[string]core.Instance{}},
		catalog: []worker.TemplateMetadata{
			{ID: "large", ManifestSHA256: testTemplateDigest("large-disk"), Profile: imagespec.Profile{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 64}},
			{ID: "small", ManifestSHA256: testTemplateDigest("small-disk"), Profile: imagespec.Profile{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 16}},
		},
	}
	cfg := Config{
		ID:         "node-multi-disk",
		StateDir:   filepath.Join(base, "node"),
		ClusterID:  "cluster-multi-disk",
		TemplateID: "small",
		Worker:     workerCfg,
		PortMin:    20400,
		PortMax:    20420,
	}
	agent, err := newAgent(cfg, eng, resources, true)
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()

	ctx := context.Background()
	assertAccepting := func(step string, want bool) {
		t.Helper()
		routine := agent.routineInfo(ctx)
		if routine.Info == nil {
			t.Fatalf("%s: routineInfo nil: %+v", step, routine)
		}
		if err := ValidatePlacementInfo(*routine.Info); err != nil {
			t.Fatalf("%s: invalid placement info: %v", step, err)
		}
		if routine.Info.Heartbeat.Accepting != want {
			t.Fatalf("%s: routineInfo Accepting=%t, want %t (cap=%+v)", step, routine.Info.Heartbeat.Accepting, want, routine.Info.Placement.Capacity)
		}
		proved := agent.describe(ctx, true)
		if proved.Info == nil {
			t.Fatalf("%s: describe(prove=true) nil: %+v", step, proved)
		}
		if proved.Info.Heartbeat.Accepting != want {
			t.Fatalf("%s: describe(prove=true) Accepting=%t, want %t", step, proved.Info.Heartbeat.Accepting, want)
		}
	}

	// Both templates fit initially (96 MiB available).
	assertAccepting("initial-both-fit", true)

	// Hold 64 MiB disk -> 32 MiB left: large (64 MiB) no longer fits, small (16 MiB) STILL fits.
	claim1, err := resources.AcquireWithDisk(ctx, "disk-hold-1", home, 1000, 128<<20, 64<<20, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer claim1.Finish(false, false)
	assertAccepting("only-small-fits", true)

	// Hold another 24 MiB disk -> 8 MiB left: NEITHER small (16 MiB) nor large (64 MiB) fits,
	// even though CPU (6 cores left) and RAM (>3.7 GiB left) have ample headroom.
	claim2, err := resources.AcquireWithDisk(ctx, "disk-hold-2", home, 1000, 128<<20, 24<<20, 64)
	if err != nil {
		t.Fatal(err)
	}
	assertAccepting("no-template-fits-disk", false)

	// Releasing claim2 restores 32 MiB available disk -> small fits again.
	if err := claim2.Finish(false, false); err != nil {
		t.Fatal(err)
	}
	assertAccepting("small-fits-again", true)
}
