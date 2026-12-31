package worker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func buildFCTemplateDir(t *testing.T, firecrackerBin, kernelBin string, vcpus, memMiB, diskMiB int, envdTag, memTag, stateTag string, launch *imagespec.RuntimePlan) (string, fctemplate.Manifest) {
	t.Helper()
	dir := t.TempDir()
	fcBytes, err := os.ReadFile(firecrackerBin)
	if err != nil {
		t.Fatal(err)
	}
	kernelBytes, err := os.ReadFile(kernelBin)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"snapshot.mem": memTag, "snapshot.state": stateTag} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fcSparseDisk(t, filepath.Join(dir, "rootfs.ext4"), int64(diskMiB)*fctemplate.MiB)
	m := fctemplate.Manifest{
		Schema:            fctemplate.Schema,
		VCPUs:             vcpus,
		MemMiB:            memMiB,
		DiskSizeMB:        diskMiB,
		DrivePath:         firecracker.JailDisk,
		FirecrackerSHA256: digestBytes(fcBytes),
		KernelSHA256:      digestBytes(kernelBytes),
		EnvdSHA256:        digestBytes([]byte(envdTag)),
	}
	m, err = m.Measure(dir)
	if err != nil {
		t.Fatal(err)
	}
	writeFCTemplateManifest(t, dir, m)
	if launch != nil {
		b, err := json.Marshal(imagespec.Manifest{Launch: launch})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, m
}

func multiTemplateConfigFixture(t *testing.T) (Config, fctemplate.Manifest, fctemplate.Manifest) {
	t.Helper()
	assets := t.TempDir()
	fcBin := filepath.Join(assets, "firecracker")
	kernelBin := filepath.Join(assets, "vmlinux")
	for path, body := range map[string]string{fcBin: "vmm-bin", kernelBin: "kernel-bin"} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	dirSmall, mSmall := buildFCTemplateDir(t, fcBin, kernelBin, 1, 512, 1, "envd-small", "mem-small", "state-small", nil)
	dirLarge, mLarge := buildFCTemplateDir(t, fcBin, kernelBin, 2, 1024, 2, "envd-large", "mem-large", "state-large", &imagespec.RuntimePlan{
		Mode:       imagespec.ApplicationMode,
		Command:    []string{"/usr/local/bin/app"},
		User:       "user",
		WorkingDir: "/home/user",
		Readiness:  &imagespec.Probe{Kind: "http", Port: 8080, Path: "/healthz", TimeoutSeconds: 10},
	})
	c := Config{
		Firecracker:             fcBin,
		Kernel:                  kernelBin,
		Helper:                  "/opt/cellglen/vmm-helper",
		Home:                    filepath.Join(t.TempDir(), "home"),
		CPUCount:                1,
		MemoryMB:                512,
		DiskSizeMB:              1,
		OperationTimeoutSeconds: 5,
		Templates: []TemplateConfig{
			{ID: "large", Dir: dirLarge, CPUCount: 2, MemoryMB: 1024, DiskSizeMB: 2},
			{ID: "small", Dir: dirSmall, CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1},
		},
	}
	return c, mSmall, mLarge
}

func TestNewFirecrackerRejectsMismatchedDefaultPlacement(t *testing.T) {
	c, _ := fcTemplateFixture(t, 1)
	c.Helper = "/opt/vmm-helper"
	root := t.TempDir()
	load := loadFCJailConfig
	t.Cleanup(func() { loadFCJailConfig = load })
	loadFCJailConfig = func(string) (firecracker.JailConfig, error) {
		return firecracker.JailConfig{Home: c.Home, Firecracker: c.Firecracker, Kernel: c.Kernel, NodeUID: os.Getuid(), StateDir: c.Home, CgroupRoot: root, Slots: 1}, nil
	}
	// Neither a root-style directory nor a plain leaf can accept legacy
	// placement outside the node's own cgroup.
	for _, kind := range []string{"root", "leaf", "delegated"} {
		if kind != "root" {
			fcMust(t, os.WriteFile(filepath.Join(root, "cgroup.type"), []byte("domain\n"), 0600))
		}
		enabled := ""
		if kind == "delegated" {
			enabled = "cpu memory\n"
		}
		fcMust(t, os.WriteFile(filepath.Join(root, "cgroup.subtree_control"), []byte(enabled), 0600))
		if _, err := NewFirecracker(c, &NodeResources{}); err == nil || !strings.Contains(err.Error(), "configure nodeResources.runtimeCPU") {
			t.Fatalf("%s mismatch did not fail at worker startup: %v", kind, err)
		}
	}
}

func TestNewFirecrackerWarnsAboutUndersizedFlatQuota(t *testing.T) {
	c, _, _ := multiTemplateConfigFixture(t)
	load, logger := loadFCJailConfig, slog.Default()
	t.Cleanup(func() {
		loadFCJailConfig = load
		slog.SetDefault(logger)
	})
	loadFCJailConfig = func(string) (firecracker.JailConfig, error) {
		return firecracker.JailConfig{Home: c.Home, Firecracker: c.Firecracker, Kernel: c.Kernel, NodeUID: os.Getuid(), StateDir: c.Home, CgroupRoot: "/delegated/workloads", Slots: 1}, nil
	}
	for _, tc := range []struct {
		quota       uint64
		scale, warn bool
	}{
		{100000, false, true},
		{200000, false, false},
		{100000, true, false},
	} {
		var logs strings.Builder
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		p := &RuntimeCPUConfig{Root: "/delegated/workloads", QuotaUS: tc.quota, PeriodUS: 100000, Weight: 100, ScaleByVCPU: tc.scale}
		resources := openNumeric(t, filepath.Join(t.TempDir(), "resources"), Guaranteed, 8<<30, numericReader())
		resources.cfg.RuntimeCPU = p
		_, err := NewFirecracker(c, resources)
		fcMust(t, err)
		if got := strings.Contains(logs.String(), "scaleByVcpu: true"); got != tc.warn || got && !strings.Contains(logs.String(), "maxVCPUs=2") {
			t.Fatalf("warning for %+v: %q", p, logs.String())
		}
	}
}

func TestFirecrackerMultiTemplateConfigValidation(t *testing.T) {
	good := Config{
		Firecracker:             "/opt/firecracker",
		Kernel:                  "/opt/vmlinux",
		Helper:                  "/opt/vmm-helper",
		Home:                    "/var/lib/cellglen/fc",
		CPUCount:                1,
		MemoryMB:                512,
		DiskSizeMB:              1024,
		OperationTimeoutSeconds: 60,
		Templates: []TemplateConfig{
			{ID: "base", Dir: "/opt/templates/base", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024},
			{ID: "python", Dir: "/opt/templates/python", CPUCount: 2, MemoryMB: 1024, DiskSizeMB: 2048},
		},
	}
	if err := ValidateConfigFields(good); err != nil {
		t.Fatalf("valid multi-template config rejected: %v", err)
	}
	reordered := good
	reordered.Templates = []TemplateConfig{good.Templates[1], good.Templates[0]}
	if !good.Equal(reordered) {
		t.Fatal("Config.Equal was sensitive to template order")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
	}{
		{"mixed-templateDir-and-templates", func(c *Config) { c.TemplateDir = "/opt/templates/legacy" }},
		{"duplicate-id", func(c *Config) {
			c.Templates = append([]TemplateConfig(nil), c.Templates...)
			c.Templates[1].ID = c.Templates[0].ID
		}},
		{"duplicate-dir", func(c *Config) {
			c.Templates = append([]TemplateConfig(nil), c.Templates...)
			c.Templates[1].Dir = c.Templates[0].Dir
		}},
		{"invalid-id", func(c *Config) {
			c.Templates = append([]TemplateConfig(nil), c.Templates...)
			c.Templates[1].ID = "../escape"
		}},
		{"relative-dir", func(c *Config) {
			c.Templates = append([]TemplateConfig(nil), c.Templates...)
			c.Templates[1].Dir = "relative/path"
		}},
		{"root-dir", func(c *Config) {
			c.Templates = append([]TemplateConfig(nil), c.Templates...)
			c.Templates[1].Dir = "/"
		}},
		{"invalid-cpu", func(c *Config) {
			c.Templates = append([]TemplateConfig(nil), c.Templates...)
			c.Templates[1].CPUCount = 33
		}},
		{"invalid-memory", func(c *Config) {
			c.Templates = append([]TemplateConfig(nil), c.Templates...)
			c.Templates[1].MemoryMB = 64
		}},
		{"invalid-disk", func(c *Config) {
			c.Templates = append([]TemplateConfig(nil), c.Templates...)
			c.Templates[1].DiskSizeMB = 0
		}},
		{"exceeds-max-templates", func(c *Config) {
			entries := make([]TemplateConfig, 0, MaxTemplates+1)
			for i := range MaxTemplates + 1 {
				entries = append(entries, TemplateConfig{
					ID:         "tpl-" + strings.Repeat("a", 1) + string(rune('a'+i/26)) + string(rune('a'+i%26)),
					Dir:        filepath.Join("/opt/templates", string(rune('a'+i/26))+string(rune('a'+i%26))),
					CPUCount:   1,
					MemoryMB:   512,
					DiskSizeMB: 1024,
				})
			}
			c.Templates = entries
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := good
			tc.mutate(&bad)
			if ValidateConfigFields(bad) == nil {
				t.Fatalf("accepted invalid multi-template config: %s", tc.name)
			}
		})
	}
}

func TestFirecrackerLoadMultipleTemplatesAndPreEffectRefusal(t *testing.T) {
	c, mSmall, mLarge := multiTemplateConfigFixture(t)
	loaded, err := loadFCTemplates(c)
	if err != nil {
		t.Fatalf("loadFCTemplates failed: %v", err)
	}
	if len(loaded) != 2 || loaded[0].id != "large" || loaded[1].id != "small" {
		t.Fatalf("unexpected sorted template catalog: %+v", loaded)
	}
	if loaded[0].cacheDir == loaded[1].cacheDir || loaded[0].identity == loaded[1].identity {
		t.Fatal("distinct templates collided in published cache")
	}
	if err := validateFCCache(loaded[0].cacheDir, mLarge); err != nil {
		t.Fatalf("large cache invalid: %v", err)
	}
	if err := validateFCCache(loaded[1].cacheDir, mSmall); err != nil {
		t.Fatalf("small cache invalid: %v", err)
	}
	if loaded[0].appManifest.Launch == nil || loaded[0].appManifest.Launch.Mode != imagespec.ApplicationMode {
		t.Fatal("large template lost application launch contract")
	}
	if loaded[1].appManifest.Launch != nil {
		t.Fatal("small agent template unexpectedly gained application launch contract")
	}

	// If ANY template in a multi-template set is invalid, fail BEFORE creating Home.
	for _, corruption := range []string{"bad-geometry", "bad-artifact-hash", "bad-app-manifest"} {
		t.Run(corruption, func(t *testing.T) {
			bad, _, mBad := multiTemplateConfigFixture(t)
			switch corruption {
			case "bad-geometry":
				bad.Templates[0].DiskSizeMB = 99
			case "bad-artifact-hash":
				mBad.SnapshotMemSHA256 = digestBytes([]byte("corrupt"))
				writeFCTemplateManifest(t, bad.Templates[0].Dir, mBad)
			case "bad-app-manifest":
				if err := os.WriteFile(filepath.Join(bad.Templates[0].Dir, "manifest.json"), []byte(`{"launch":{"mode":"application"}}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := loadFCTemplates(bad); err == nil {
				t.Fatalf("accepted invalid second template (%s)", corruption)
			}
			if _, err := os.Lstat(bad.Home); !os.IsNotExist(err) {
				t.Fatalf("partial invalid multi-template config created runtime home: %v", err)
			}
		})
	}
}

func TestFirecrackerIsolatesCorruptStaticTemplate(t *testing.T) {
	cfg, _, _ := multiTemplateConfigFixture(t)
	corrupt := cfg.Templates[0]
	if err := os.WriteFile(filepath.Join(corrupt.Dir, "snapshot.state"), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	load := loadFCJailConfig
	t.Cleanup(func() { loadFCJailConfig = load })
	loadFCJailConfig = func(string) (firecracker.JailConfig, error) {
		return firecracker.JailConfig{Home: cfg.Home, Firecracker: cfg.Firecracker, Kernel: cfg.Kernel, NodeUID: os.Getuid(), StateDir: cfg.Home, CgroupRoot: cfg.Home, Slots: 1}, nil
	}
	resources := openNumeric(t, filepath.Join(t.TempDir(), "resources"), Guaranteed, 8<<30, numericReader())
	resources.cfg.RuntimeCPU = &RuntimeCPUConfig{Root: cfg.Home, ScaleByVCPU: true}
	engine, err := NewFirecracker(cfg, resources)
	if err != nil {
		t.Fatal(err)
	}
	entries, failed := engine.TemplateCatalog(), engine.FailedStaticTemplates()
	if len(entries) != 1 || entries[0].ID != "small" || len(failed) != 1 || failed[0] != corrupt.ID {
		t.Fatalf("good/bad template isolation failed: ready=%+v failed=%v", entries, failed)
	}
	if _, ok := engine.registeredTemplate(corrupt.ID); ok {
		t.Fatal("corrupt template became a valid provisioning source")
	}
	cfg.TemplateDir, cfg.Templates = corrupt.Dir, nil
	cfg.CPUCount, cfg.MemoryMB, cfg.DiskSizeMB = corrupt.CPUCount, corrupt.MemoryMB, corrupt.DiskSizeMB
	if _, err := NewFirecracker(cfg, resources); err == nil {
		t.Fatal("single-template startup accepted corrupt restore artifacts")
	}
}

func TestFirecrackerMultiTemplateValidationOrder(t *testing.T) {
	c, small, _ := multiTemplateConfigFixture(t)
	loaded, err := loadFCTemplates(c)
	if err != nil {
		t.Fatal(err)
	}
	// A shared path with a different expected digest is a separate pin.
	small.KernelSHA256 = digestBytes([]byte("other kernel"))
	writeFCTemplateManifest(t, c.Templates[1].Dir, small)
	if _, err := loadFCTemplates(c); err == nil || !strings.Contains(err.Error(), "pinned asset checksum mismatch") {
		t.Fatalf("incorrect kernel pin accepted: %v", err)
	}
	// The slower first spec must win over the later pin failure.
	if err := os.Remove(filepath.Join(c.Templates[0].Dir, "snapshot.state")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFCTemplates(c); err == nil || !strings.Contains(err.Error(), "snapshot.state") {
		t.Fatalf("wrong first spec error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(c.Templates[0].Dir, "snapshot.state"), []byte("state-large"), 0600); err != nil {
		t.Fatal(err)
	}
	writeFCTemplateManifest(t, c.Templates[1].Dir, loaded[1].manifest)
	// Overwrite a warm artifact in place without changing the directory entry.
	mem := filepath.Join(loaded[0].cacheDir, "snapshot.mem")
	if err := os.Chmod(mem, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mem, []byte("mem-wrong"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(loaded[1].cacheDir, "template.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFCTemplates(c); err == nil || !strings.Contains(err.Error(), "snapshot.mem") {
		t.Fatalf("wrong first cache error: %v", err)
	}
}

func TestFirecrackerMultiTemplateArtifactBindingAndCheckpoints(t *testing.T) {
	c, _, _ := multiTemplateConfigFixture(t)
	loaded, err := loadFCTemplates(c)
	if err != nil {
		t.Fatal(err)
	}
	n := openNumeric(t, filepath.Join(t.TempDir(), "resources"), Guaranteed, 8<<30, numericReader())
	driver := &fcAbsentDriver{}
	f := &Firecracker{
		driver:        driver,
		w:             &Worker{resources: n, config: c},
		templates:     map[string]fcValidatedTemplate{},
		templateOrder: make([]string, 0, len(loaded)),
	}
	for _, entry := range loaded {
		f.templates[entry.id] = entry
		f.templateOrder = append(f.templateOrder, entry.id)
	}

	// TemplateCatalog reports sorted canonical identities and profiles.
	catalog := f.TemplateCatalog()
	if len(catalog) != 2 || catalog[0].ID != "large" || catalog[1].ID != "small" {
		t.Fatalf("unexpected TemplateCatalog: %+v", catalog)
	}
	if catalog[0].Profile.CPUCount != 2 || catalog[0].Profile.DiskSizeMB != 2 || catalog[1].Profile.CPUCount != 1 || catalog[1].Profile.DiskSizeMB != 1 {
		t.Fatalf("unexpected catalog profiles: %+v", catalog)
	}

	smallInst := core.Instance{ID: "sb-small", TemplateID: "small", StorageMode: "none", AccessToken: strings.Repeat("a", 64), CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1, Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24983}}, CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour)}
	largeInst := core.Instance{ID: "sb-large", TemplateID: "large", StorageMode: "none", AccessToken: strings.Repeat("b", 64), CPUCount: 2, MemoryMB: 1024, DiskSizeMB: 2, Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24984}}, CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour)}
	if err := f.validateInstance(smallInst); err != nil {
		t.Fatalf("small instance rejected: %v", err)
	}
	if err := f.validateInstance(largeInst); err != nil {
		t.Fatalf("large instance rejected: %v", err)
	}
	// Cross-template geometry or unknown template must be rejected.
	wrongGeom := smallInst
	wrongGeom.CPUCount, wrongGeom.MemoryMB, wrongGeom.DiskSizeMB = 2, 1024, 2
	if f.validateInstance(wrongGeom) == nil {
		t.Fatal("small template accepted large geometry")
	}
	unknownInst := smallInst
	unknownInst.TemplateID = "missing"
	if f.validateInstance(unknownInst) == nil {
		t.Fatal("unknown template was accepted")
	}

	// Per-template checkpoint compatibility refuses cross-template runtime mixing.
	smallRT, err := f.runtimeIdentityFor("small")
	if err != nil {
		t.Fatal(err)
	}
	largeRT, err := f.runtimeIdentityFor("large")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.CheckpointCompatible(smallRT); err != nil {
		t.Fatalf("small runtime not compatible: %v", err)
	}
	if err := f.CheckpointCompatible(largeRT); err != nil {
		t.Fatalf("large runtime not compatible: %v", err)
	}
	if err := f.TemplateCheckpointCompatible("small", smallRT); err != nil {
		t.Fatalf("small template rejected own runtime: %v", err)
	}
	if err := f.TemplateCheckpointCompatible("large", largeRT); err != nil {
		t.Fatalf("large template rejected own runtime: %v", err)
	}
	if f.TemplateCheckpointCompatible("small", largeRT) == nil {
		t.Fatal("small template accepted large template runtime identity")
	}
	if f.TemplateCheckpointCompatible("large", smallRT) == nil {
		t.Fatal("large template accepted small template runtime identity")
	}

	// Create captures for both small (1 MiB) and large (2 MiB) on the same node,
	// prove template binding prevents cross-template restore, and verify export/import.
	makeCapture := func(inst core.Instance, snapID string) core.Snapshot {
		t.Helper()
		dir := filepath.Join(c.Home, "snapshots", snapID)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{"snapshot.mem": "mem-" + inst.TemplateID, "snapshot.state": "state-" + inst.TemplateID} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		fcSparseDisk(t, filepath.Join(dir, "rootfs.ext4"), int64(inst.DiskSizeMB)*fctemplate.MiB)
		if err := writeFCTemplateDescriptor(dir, inst.ID, inst.TemplateID); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "complete"), []byte("1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return core.Snapshot{ID: snapID, SourceID: inst.ID, EngineRef: "platform-" + snapID + ":capture", AccessToken: inst.AccessToken, StorageMode: "none"}
	}
	snapSmall := makeCapture(smallInst, "cap-small")
	snapLarge := makeCapture(largeInst, "cap-large")

	// Cross-template restore attempt must fail BEFORE touching resources or driver.
	crossTarget := largeInst
	crossTarget.ID = "sb-cross"
	crossTarget.AccessToken = strings.Repeat("c", 64)
	if _, err := f.Restore(context.Background(), crossTarget, core.Storage{}, snapSmall); err == nil || driver.kills != 0 || n.Status().CommittedMemoryBytes != 0 {
		t.Fatalf("cross-template restore was not rejected cleanly: err=%v kills=%d", err, driver.kills)
	}

	// Export, inspect and import both 1 MiB and 2 MiB template checkpoints on the same node.
	for _, pair := range []struct {
		inst core.Instance
		snap core.Snapshot
		rt   string
	}{
		{smallInst, snapSmall, "small"},
		{largeInst, snapLarge, "large"},
	} {
		ev, _, err := f.fcCaptureEvidenceFor(pair.inst.ID, pair.inst.TemplateID, pair.snap.ID, nil)
		if err != nil {
			t.Fatalf("%s evidence failed: %v", pair.rt, err)
		}
		exportDir := filepath.Join(t.TempDir(), "export-"+pair.rt)
		if err := os.MkdirAll(exportDir, 0700); err != nil {
			t.Fatal(err)
		}
		archivePath := filepath.Join(exportDir, "checkpoint.fc")
		if err := f.ExportCheckpoint(context.Background(), pair.snap, ev, archivePath); err != nil {
			t.Fatalf("%s export failed: %v", pair.rt, err)
		}
		graph, err := f.InspectCheckpointArchive(context.Background(), openArchive(t, archivePath), ev.Runtime)
		if err != nil {
			t.Fatalf("%s inspect failed: %v", pair.rt, err)
		}
		archiveBytes, err := os.ReadFile(archivePath)
		if err != nil {
			t.Fatal(err)
		}
		importID := "imp-" + pair.rt
		fence, err := NewCheckpointImportFence(importID, n.Identity(), c.Home, digestBytes(archiveBytes), graph)
		if err != nil {
			t.Fatal(err)
		}
		archiveFile, err := os.Open(archivePath)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.ImportCheckpoint(context.Background(), archiveFile, importID, graph, fence); err != nil {
			archiveFile.Close()
			t.Fatalf("%s import failed: %v", pair.rt, err)
		}
		archiveFile.Close()
		if err := f.ProveCheckpointGraph(context.Background(), importID, graph); err != nil {
			t.Fatalf("%s graph proof failed: %v", pair.rt, err)
		}
	}
}

func TestFirecrackerProveSuspensionRunningNonBaselineTemplate(t *testing.T) {
	c, _, _ := multiTemplateConfigFixture(t)
	loaded, err := loadFCTemplates(c)
	if err != nil {
		t.Fatal(err)
	}
	n := openNumeric(t, filepath.Join(t.TempDir(), "resources"), Guaranteed, 8<<30, numericReader())
	// Baseline worker config is small (1/512/1); test ProveSuspensionRunning on large (2/1024/2).
	largeInst := core.Instance{
		ID:          "fc-suspend-large",
		StorageMode: "none",
		TemplateID:  "large",
		AccessToken: strings.Repeat("b", 64),
		CPUCount:    2,
		MemoryMB:    1024,
		DiskSizeMB:  2,
		Ports:       []core.PortMapping{{GuestPort: core.EnvdPort}},
		CreatedAt:   time.Now().Add(-time.Minute),
		ExpiresAt:   time.Now().Add(time.Hour),
		Owner:       core.ExecutionOwner{NodeID: "node-one", Incarnation: "incarnation-one", Generation: 1},
	}
	claim, err := n.Acquire(context.Background(), largeInst.ID, c.Home, 2000, 1024<<20)
	if err != nil {
		t.Fatal(err)
	}
	finishResource(t, claim, true, true)
	counter, err := readProcessCounters(uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = n.db.Exec("UPDATE resident SET pid=?,start_ticks=?,uid=?,exe_dev=1,exe_ino=2 WHERE sid=?", os.Getpid(), counter.start, os.Getuid(), largeInst.ID); err != nil {
		t.Fatal(err)
	}
	driver := &fcSuspensionDriver{run: fcRun{PID: os.Getpid(), StartTicks: counter.start}, state: "Running"}
	w := &Worker{resources: n, config: c}
	w.client = &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.Path != "/health" || r.URL.Host != testSlotOneEnvd {
			return nil, errors.New("unexpected guest request")
		}
		h := make(http.Header)
		h.Set("X-Envd-Version", "0.11.7-multi")
		return &http.Response{StatusCode: http.StatusNoContent, Header: h, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	f := newTestPeerEngine(w, largeInst.ID)
	f.driver = driver
	f.templates = make(map[string]fcValidatedTemplate, len(loaded))
	f.templateOrder = make([]string, 0, len(loaded))
	for _, entry := range loaded {
		f.templates[entry.id] = entry
		f.templateOrder = append(f.templateOrder, entry.id)
	}
	run, err := f.fcSuspensionRun(t.Context(), largeInst)
	if err != nil {
		t.Fatal(err)
	}
	intent := SuspensionIntent{Origin: "paused", OperationKey: "resume-large", FreezeKey: "freeze-large"}
	if err := f.w.writeSuspension(largeInst, &suspensionWitness{
		Version:      2,
		Identity:     suspensionIdentity(largeInst),
		Run:          run,
		Cycle:        1,
		Phase:        "running",
		FreezeKey:    intent.FreezeKey,
		OperationKey: intent.OperationKey,
	}); err != nil {
		t.Fatal(err)
	}
	res, err := f.ProveSuspensionRunning(context.Background(), largeInst, core.Storage{}, intent)
	if err != nil {
		t.Fatalf("ProveSuspensionRunning rejected valid non-baseline template: %v", err)
	}
	if res.EnvdVersion != "0.11.7-multi" {
		t.Fatalf("unexpected envd version: %q", res.EnvdVersion)
	}
	// Wrong geometry for large must still be rejected.
	wrongGeom := largeInst
	wrongGeom.CPUCount = 1
	if _, err := f.ProveSuspensionRunning(context.Background(), wrongGeom, core.Storage{}, intent); err == nil {
		t.Fatal("ProveSuspensionRunning accepted mismatched template geometry")
	}
}

func TestFirecrackerCheckpointArchiveTemplateMismatchAndUntaggedAmbiguity(t *testing.T) {
	// Node with TWO templates sharing identical runtime geometry (1 vCPU, 512 MiB, 1 MiB disk)
	// and identical Firecracker/kernel/envd digests.
	binDir := t.TempDir()
	fcBin := filepath.Join(binDir, "firecracker")
	kernelBin := filepath.Join(binDir, "vmlinux")
	if err := os.WriteFile(fcBin, []byte("fc-same-disk"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kernelBin, []byte("kernel-same-disk"), 0600); err != nil {
		t.Fatal(err)
	}
	alphaDir, _ := buildFCTemplateDir(t, fcBin, kernelBin, 1, 512, 1, "same-envd", "mem-alpha", "state-alpha", nil)
	betaDir, _ := buildFCTemplateDir(t, fcBin, kernelBin, 1, 512, 1, "same-envd", "mem-beta", "state-beta", nil)
	c := Config{
		Firecracker:             fcBin,
		Kernel:                  kernelBin,
		Helper:                  "/opt/cellglen/vmm-helper",
		Home:                    filepath.Join(t.TempDir(), "home"),
		CPUCount:                1,
		MemoryMB:                512,
		DiskSizeMB:              1,
		OperationTimeoutSeconds: 5,
		Templates: []TemplateConfig{
			{ID: "alpha", Dir: alphaDir, CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1},
			{ID: "beta", Dir: betaDir, CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1},
		},
	}
	loaded, err := loadFCTemplates(c)
	if err != nil {
		t.Fatal(err)
	}
	n := openNumeric(t, filepath.Join(t.TempDir(), "resources"), Guaranteed, 4<<30, numericReader())
	f := &Firecracker{
		driver:        &fcAbsentDriver{},
		w:             &Worker{resources: n, config: c},
		templates:     map[string]fcValidatedTemplate{},
		templateOrder: make([]string, 0, len(loaded)),
	}
	for _, entry := range loaded {
		f.templates[entry.id] = entry
		f.templateOrder = append(f.templateOrder, entry.id)
	}
	alphaRT, err := f.runtimeIdentityFor("alpha")
	if err != nil {
		t.Fatal(err)
	}
	betaRT, err := f.runtimeIdentityFor("beta")
	if err != nil {
		t.Fatal(err)
	}
	if alphaRT != betaRT {
		t.Fatalf("fixture requires identical runtime identities for alpha and beta: %+v vs %+v", alphaRT, betaRT)
	}

	writeCap := func(snapID, sourceID, templateID string) core.Snapshot {
		t.Helper()
		dir := filepath.Join(c.Home, "snapshots", snapID)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{"snapshot.mem": "mem", "snapshot.state": "state"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		fcSparseDisk(t, filepath.Join(dir, "rootfs.ext4"), 1*fctemplate.MiB)
		if err := writeFCTemplateDescriptor(dir, sourceID, templateID); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "complete"), []byte("1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return core.Snapshot{ID: snapID, SourceID: sourceID, EngineRef: "platform-" + snapID + ":capture", AccessToken: strings.Repeat("a", 64), StorageMode: "none"}
	}

	// (b) Archive descriptor templateID mismatch must fail BEFORE import staging,
	// even when alpha and beta share identical RuntimeIdentity.
	snapAlpha := writeCap("cap-alpha", "sb-alpha", "alpha")
	evAlpha, _, err := f.fcCaptureEvidenceFor("sb-alpha", "alpha", snapAlpha.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	exportAlphaDir := filepath.Join(t.TempDir(), "export-alpha")
	if err := os.MkdirAll(exportAlphaDir, 0700); err != nil {
		t.Fatal(err)
	}
	alphaArchive := filepath.Join(exportAlphaDir, "alpha.fc")
	if err := f.ExportCheckpoint(context.Background(), snapAlpha, evAlpha, alphaArchive); err != nil {
		t.Fatal(err)
	}
	if _, err := f.InspectTemplateCheckpointArchive(context.Background(), "alpha", openArchive(t, alphaArchive), alphaRT); err != nil {
		t.Fatalf("InspectTemplateCheckpointArchive rejected matching template alpha: %v", err)
	}
	if _, err := f.InspectTemplateCheckpointArchive(context.Background(), "beta", openArchive(t, alphaArchive), betaRT); err == nil {
		t.Fatal("InspectTemplateCheckpointArchive accepted alpha archive for selected template beta")
	}

	// (a) Untagged capture/archive (d.TemplateID == "") on a node with two same-disk
	// templates must fail closed as ambiguous in evidence, inspection, and import.
	snapUntagged := writeCap("cap-untagged", "sb-legacy", "")
	if _, _, err := f.fcCaptureEvidence("sb-legacy", snapUntagged.ID); err == nil {
		t.Fatal("fcCaptureEvidence silently attributed ambiguous untagged capture")
	}
	// Export with explicit expectedRuntime (simulating a legacy exporter), then
	// verify receiver refuses ambiguous untagged archive in inspect AND import.
	evUntagged, _, err := f.fcCaptureEvidenceFor("sb-legacy", "", snapUntagged.ID, &alphaRT)
	if err != nil {
		t.Fatalf("expectedRuntime untagged evidence failed: %v", err)
	}
	exportLegacyDir := filepath.Join(t.TempDir(), "export-legacy")
	if err := os.MkdirAll(exportLegacyDir, 0700); err != nil {
		t.Fatal(err)
	}
	legacyArchive := filepath.Join(exportLegacyDir, "legacy.fc")
	if err := f.ExportCheckpoint(context.Background(), snapUntagged, evUntagged, legacyArchive); err != nil {
		t.Fatal(err)
	}
	if _, err := f.InspectCheckpointArchive(context.Background(), openArchive(t, legacyArchive), alphaRT); err == nil {
		t.Fatal("InspectCheckpointArchive accepted ambiguous untagged archive on same-disk multi-template node")
	}
	if _, err := f.InspectTemplateCheckpointArchive(context.Background(), "alpha", openArchive(t, legacyArchive), alphaRT); err == nil {
		t.Fatal("InspectTemplateCheckpointArchive accepted ambiguous untagged archive on same-disk multi-template node")
	}
	legacyBytes, err := os.ReadFile(legacyArchive)
	if err != nil {
		t.Fatal(err)
	}
	graph := fcCheckpointGraph(evUntagged, time.Unix(0, 0))
	fence, err := NewCheckpointImportFence("imp-ambiguous", n.Identity(), c.Home, digestBytes(legacyBytes), graph)
	if err != nil {
		t.Fatal(err)
	}
	archiveFile, err := os.Open(legacyArchive)
	if err != nil {
		t.Fatal(err)
	}
	defer archiveFile.Close()
	if err := f.ImportCheckpoint(context.Background(), archiveFile, "imp-ambiguous", graph, fence); err == nil {
		t.Fatal("ImportCheckpoint accepted ambiguous untagged archive on same-disk multi-template node")
	}
	if _, err := os.Lstat(f.importStaging("imp-ambiguous")); !os.IsNotExist(err) {
		t.Fatalf("failed ambiguous import created staging directory: %v", err)
	}
}
