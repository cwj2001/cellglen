package templatebuild

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"golang.org/x/sys/unix"
)

func workspaceManager(t *testing.T, cfg Config, metadata MetadataStore, ready OnReadyFunc) *Manager {
	t.Helper()
	m, err := NewManager(cfg, metadata, ready, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func workspaceBuildFixture(t *testing.T, parent, id string) string {
	t.Helper()
	path := filepath.Join(parent, id+"-42")
	if err := os.MkdirAll(filepath.Join(path, "template"), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func requireWorkspacePath(t *testing.T, path string, exists bool) {
	t.Helper()
	_, err := os.Lstat(path)
	if exists && err != nil || !exists && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("workspace path %s: %v; want exists=%t", path, err, exists)
	}
}

func TestManagerConcurrentWorkspacesFenceStartupRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, bases, _ := sharedBaseLifecycleConfig(t, false)
		metadata := &memoryMetadata{names: make(map[string]*BuildRecord)}
		paths := make(map[string]string)
		outDirs := make(chan BuildRequest, 2)
		buildRelease := make(chan struct{})
		builder := cfg.Builder
		cfg.Builder = lifecycleBuilderFunc(func(ctx context.Context, req BuildRequest, logf func(string)) (BuildArtifact, error) {
			outDirs <- req
			select {
			case <-ctx.Done():
				return BuildArtifact{}, ctx.Err()
			case <-buildRelease:
				return builder.Build(ctx, req, logf)
			}
		})
		firstRelease, secondRelease := make(chan struct{}), make(chan struct{})
		pause := func(release <-chan struct{}) OnReadyFunc {
			return func(ctx context.Context, _ BuildRecord) ([]string, map[string]string, error) {
				select {
				case <-ctx.Done():
					return nil, nil, ctx.Err()
				case <-release:
					return nil, nil, nil
				}
			}
		}
		first := workspaceManager(t, cfg, metadata, pause(firstRelease))
		second := workspaceManager(t, cfg, metadata, pause(secondRelease))
		spaces := filepath.Join(cfg.WorkDir, managerWorkspacesDir)
		orphanID := "build-" + strings.Repeat("a", 32)
		orphan := workspaceBuildFixture(t, spaces, orphanID)
		orphanBase := recoveryPinBase(t, BuilderDaemonConfig{WorkDir: cfg.WorkDir}, bases, "orphan", buildBaseHolder("orphan", orphanID))
		a := startLifecycleBuild(t, t.Context(), first, "first")
		b := startLifecycleBuild(t, t.Context(), second, "second")
		synctest.Wait()
		for range 2 {
			select {
			case req := <-outDirs:
				paths[req.BuildID] = filepath.Dir(req.OutDir)
				if filepath.Dir(paths[req.BuildID]) != spaces {
					t.Fatalf("build workspace %s is outside %s", paths[req.BuildID], spaces)
				}
			default:
				t.Fatal("both builds must enter concurrently")
			}
		}
		checkBusyStartup := func(t *testing.T, paths ...string) {
			t.Helper()
			workspaceManager(t, cfg, metadata, nil)
			for _, path := range paths {
				requireWorkspacePath(t, path, true)
			}
			requireWorkspacePath(t, orphan, true)
			requireBaseGC(t, bases) // Startup must also skip pin recovery while busy.
		}
		checkBusyStartup(t, paths[a.BuildID], paths[b.BuildID])
		close(buildRelease)
		synctest.Wait()
		for m, rec := range map[*Manager]BuildRecord{first: a, second: b} {
			if got := lifecycleStatus(t, m, rec, 0); got.Status != StatusBuilding || got.ManifestSHA256 == "" {
				t.Fatalf("build did not reach post-publication sync: %+v", got)
			}
		}
		checkBusyStartup(t, paths[a.BuildID], paths[b.BuildID])

		close(firstRelease)
		synctest.Wait()
		requireWorkspacePath(t, paths[a.BuildID], false)
		checkBusyStartup(t, paths[b.BuildID])

		close(secondRelease)
		synctest.Wait()
		requireWorkspacePath(t, paths[b.BuildID], false)
		workspaceManager(t, cfg, metadata, nil)
		requireWorkspacePath(t, orphan, false)
		requireBaseGC(t, bases, orphanBase)
	})
}

type workspaceRecoveryMetadata struct {
	MetadataStore
	onLookup func()
	onList   func() error
}

func (m workspaceRecoveryMetadata) LookupTemplate(ctx context.Context, name string) (BuildRecord, error) {
	if m.onLookup != nil {
		m.onLookup()
	}
	return m.MetadataStore.LookupTemplate(ctx, name)
}

func (m workspaceRecoveryMetadata) ListManagedTemplates(ctx context.Context) ([]BuildRecord, error) {
	if err := m.onList(); err != nil {
		return nil, err
	}
	return m.MetadataStore.ListManagedTemplates(ctx)
}

func TestManagerStartupHoldsExclusiveLockAcrossRecovery(t *testing.T) {
	cfg, bases, _ := sharedBaseLifecycleConfig(t, false)
	orphanID := "build-" + strings.Repeat("b", 32)
	spaces := filepath.Join(cfg.WorkDir, managerWorkspacesDir)
	path := workspaceBuildFixture(t, spaces, orphanID)
	orphanBase := recoveryPinBase(t, BuilderDaemonConfig{WorkDir: cfg.WorkDir}, bases, "orphan", buildBaseHolder("orphan", orphanID))
	checkExclusive := func() {
		t.Helper()
		f, err := os.Open(filepath.Join(spaces, workspaceLockName))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
			t.Fatalf("builder could enter during recovery: flock=%v", err)
		}
	}
	metadata := workspaceRecoveryMetadata{
		MetadataStore: &memoryMetadata{},
		onLookup:      checkExclusive,
		onList: func() error {
			checkExclusive()
			requireWorkspacePath(t, path, true)
			return nil
		},
	}
	workspaceManager(t, cfg, metadata, nil)
	requireWorkspacePath(t, path, false)
	requireBaseGC(t, bases, orphanBase)
}

func TestPublishedManagerWorkspaceCrashRecovery(t *testing.T) {
	for _, layout := range []string{"v0.9.2", "v0.9.1"} {
		t.Run(layout, func(t *testing.T) {
			ctx := t.Context()
			cfg, bases, publishedBase := sharedBaseLifecycleConfig(t, false)
			daemonCfg, _ := builderRecoveryFixture(t)
			daemonCfg.WorkDir, daemonCfg.Store, daemonCfg.Firecracker = cfg.WorkDir, cfg.Store, *cfg.Firecracker
			store, err := OpenStore(cfg.Store)
			if err != nil {
				t.Fatal(err)
			}
			parent := cfg.WorkDir
			legacy := layout == "v0.9.1"
			if !legacy {
				parent = filepath.Join(parent, managerWorkspacesDir)
			}
			metadata := &memoryMetadata{names: make(map[string]*BuildRecord), deletingActive: make(map[string]bool)}
			record := func(id, hex string) BuildRecord {
				return BuildRecord{
					Spec:    BuildSpec{TemplateID: id, Alias: id, BaseImage: "alpine", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 1},
					BuildID: "build-" + strings.Repeat(hex, 32), Status: StatusBuilding,
				}
			}
			pub, active := record("published", "c"), record("active", "d")
			for _, rec := range []BuildRecord{pub, active} {
				if err := metadata.ReserveTemplate(ctx, rec); err != nil {
					t.Fatal(err)
				}
			}
			published := workspaceBuildFixture(t, parent, pub.BuildID)
			// Keep the pre-cleanup workspace and its real bundle once
			// the metadata commit lands.
			out := filepath.Join(published, "template")
			artifact, err := cfg.Builder.Build(ctx, BuildRequest{Spec: pub.Spec, BuildID: pub.BuildID, OutDir: out}, nil)
			if err != nil {
				t.Fatal(err)
			}
			manifest, err := packAndPublishBuild(ctx, store, pub.Spec, pub.BuildID, published, artifact)
			if err != nil {
				t.Fatal(err)
			}
			pub.ManifestSHA256, pub.BundleSHA256, pub.BundleBytes = manifest.ManifestSHA256, manifest.BundleSHA256, manifest.BundleBytes
			pub.Status = StatusError // The controller's metadata lease expired after publication.
			if err := metadata.UpdateTemplateBuild(ctx, pub); err != nil {
				t.Fatal(err)
			}
			manifestPath := filepath.Join(cfg.Store.LocalDir, pub.Spec.TemplateID, pub.BuildID, bundleManifestName)
			publishedBytes, err := os.ReadFile(manifestPath)
			if err != nil {
				t.Fatal(err)
			}
			livePath := workspaceBuildFixture(t, parent, active.BuildID)
			recoveryPinBase(t, daemonCfg, bases, "active", buildBaseHolder(active.Spec.TemplateID, active.BuildID))
			outside := workspaceBuildFixture(t, t.TempDir(), pub.BuildID)
			link := filepath.Join(parent, "build-"+strings.Repeat("e", 32)+"-42")
			if err := os.Symlink(outside, link); err != nil {
				t.Fatal(err)
			}
			foreignID := "operator"
			if legacy {
				foreignID = "build-" + strings.Repeat("f", 32) // Looks valid, but has no metadata witness.
			}
			foreign := workspaceBuildFixture(t, parent, foreignID)
			requireBaseGC(t, bases)

			if legacy {
				requireUpgradeBlocked := func() {
					t.Helper()
					if daemon, err := newBuilderServer(daemonCfg, FakeBuilder{}); err == nil {
						_ = daemon.Close()
						t.Fatal("standalone builder started first on an unreconciled shared legacy workDir")
					} else if !strings.Contains(err.Error(), "requires Manager startup reconciliation") {
						t.Fatal(err)
					}
				}
				requireUpgradeBlocked()
				// An overlapping daemon startup must not bypass the gate
				// just because another daemon owns the sweep lock.
				daemonLock, err := os.Open(filepath.Join(cfg.WorkDir, builderJobsDir, workspaceLockName))
				if err != nil {
					t.Fatal(err)
				}
				defer daemonLock.Close()
				if err := unix.Flock(int(daemonLock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
					t.Fatal(err)
				}
				requireUpgradeBlocked()
				if err := unix.Flock(int(daemonLock.Fd()), unix.LOCK_UN); err != nil {
					t.Fatal(err)
				}
				dedicated := daemonCfg
				dedicated.WorkDir = filepath.Join(filepath.Dir(cfg.WorkDir), "daemon-work")
				startRecoveryBuilder(t, dedicated, FakeBuilder{})
			} else {
				startRecoveryBuilder(t, daemonCfg, FakeBuilder{})
			}
			requireWorkspacePath(t, published, true)
			requireBaseGC(t, bases)

			manager := workspaceManager(t, cfg, metadata, nil)
			startRecoveryBuilder(t, daemonCfg, FakeBuilder{})
			requireWorkspacePath(t, published, false)
			for _, path := range []string{livePath, outside, link, foreign} {
				requireWorkspacePath(t, path, true)
			}
			requireBaseGC(t, bases)
			if err := bases.VerifyBaseIntegrity(ctx, publishedBase); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(manifestPath); err != nil || !bytes.Equal(got, publishedBytes) {
				t.Fatalf("startup changed the immutable manifest: %v", err)
			}
			if legacy {
				// Once reconciliation succeeds, a subsequent startup does
				// not take custody of more entries in the legacy root.
				late := workspaceBuildFixture(t, parent, pub.BuildID)
				workspaceManager(t, cfg, metadata, nil)
				requireWorkspacePath(t, late, true)
			}
			if err := manager.DeleteTemplate(ctx, pub.Spec.TemplateID); err != nil {
				t.Fatal(err)
			}
			requireBaseGC(t, bases, publishedBase)
		})
	}
}

func TestLegacyManagerSweepRequiresSafeRootAndMetadata(t *testing.T) {
	cfg := lifecycleConfig(t, FakeBuilder{})
	id := "build-" + strings.Repeat("0", 32)
	legacy := workspaceBuildFixture(t, cfg.WorkDir, id)
	metadata := &memoryMetadata{names: make(map[string]*BuildRecord)}
	rec := BuildRecord{Spec: BuildSpec{TemplateID: "crashed", Alias: "crashed"}, BuildID: id, Status: StatusBuilding}
	if err := metadata.ReserveTemplate(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	rec.Status = StatusError
	if err := metadata.UpdateTemplateBuild(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfg.WorkDir, 0770); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(cfg.WorkDir, managerWorkspacesDir, managerLegacyReconciled)
	workspaceManager(t, cfg, metadata, nil)
	requireWorkspacePath(t, legacy, true)
	requireWorkspacePath(t, marker, false)

	if err := os.Chmod(cfg.WorkDir, 0700); err != nil {
		t.Fatal(err)
	}
	unavailable := errors.New("metadata unavailable")
	if m, err := NewManager(cfg, workspaceRecoveryMetadata{MetadataStore: metadata, onList: func() error { return unavailable }}, nil, nil); !errors.Is(err, unavailable) {
		if m != nil {
			_ = m.Close()
		}
		t.Fatalf("startup without reliable build metadata: %v", err)
	}
	requireWorkspacePath(t, legacy, true)
	requireWorkspacePath(t, marker, false)
	workspaceManager(t, cfg, metadata, nil)
	requireWorkspacePath(t, legacy, false)
}
