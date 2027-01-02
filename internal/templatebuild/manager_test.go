package templatebuild

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type lifecycleBuilderFunc func(context.Context, BuildRequest, func(string)) (BuildArtifact, error)

func (b lifecycleBuilderFunc) Build(ctx context.Context, req BuildRequest, logf func(string)) (BuildArtifact, error) {
	return b(ctx, req, logf)
}

func lifecycleConfig(t *testing.T, b Builder) Config {
	t.Helper()
	base := t.TempDir()
	return Config{
		Enabled: true, Builder: b, MaxConcurrentBuilds: 1, BuildTimeoutSeconds: 10,
		WorkDir: filepath.Join(base, "work"), Store: StoreConfig{LocalDir: filepath.Join(base, "store")},
		DefaultMemoryMB: 128, DefaultDiskSizeMB: 1,
	}
}

func newLifecycleManager(t *testing.T, cfg Config, ready OnReadyFunc) *Manager {
	t.Helper()
	m, err := NewManager(cfg, nil, ready, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func startLifecycleBuild(t *testing.T, ctx context.Context, m *Manager, id string) BuildRecord {
	t.Helper()
	rec, err := m.StartBuild(ctx, BuildSpec{TemplateID: id, BaseImage: "alpine"})
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func lifecycleStatus(t *testing.T, m *Manager, rec BuildRecord, offset int) BuildRecord {
	t.Helper()
	got, err := m.GetBuild(t.Context(), rec.Spec.TemplateID, rec.BuildID, offset)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func requireEmptyBuildWorkspace(t *testing.T, cfg Config) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(cfg.WorkDir, managerWorkspacesDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != workspaceLockName && entry.Name() != managerLegacyReconciled {
			t.Fatalf("abandoned build workspace: %s", entry.Name())
		}
	}
}

func TestManagerLocalBuilderProfileAndRegistryClose(t *testing.T) {
	home := t.TempDir()
	original := LoadBuilderJailConfig
	t.Cleanup(func() { LoadBuilderJailConfig = original })
	LoadBuilderJailConfig = func(string) (firecracker.JailConfig, error) {
		return firecracker.JailConfig{Home: home, Slots: 8, NodeUID: os.Getuid()}, nil
	}
	t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
	t.Setenv("PATH", home)
	if err := os.WriteFile(filepath.Join(home, "sudo"), []byte("#!/bin/sh\n[ \"$*\" = '-n /builder-helper list' ] || exit 1\nprintf '[]\\n'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	registry, image, idle, closed := builderOCIRegistry(t)
	cfg := lifecycleConfig(t, nil)
	cfg.Backend, cfg.OCI = "firecracker", registry
	cfg.Firecracker = &FirecrackerBuildConfig{
		Helper: "/builder-helper", Envd: "/envd", Source: "/recipe",
		VolumeSlots: 2, Balloon: &firecracker.BalloonConfig{}, Vsock: true,
	}
	m := newLifecycleManager(t, cfg, nil)
	profile, err := m.BuilderProfile(t.Context())
	want := BuilderProfile{Arch: runtime.GOARCH, OCINative: true, VolumeSlots: 2, Balloon: true, Vsock: true}
	if err != nil || profile != want {
		t.Fatalf("local Firecracker profile = %+v, %v; want %+v", profile, err, want)
	}
	makeBuilderRegistryConnectionIdle(t, m.builder.(*FirecrackerBuilder), image, idle)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	awaitBuilderSignal(t, closed, "manager registry connection close")
}

func TestManagerFakeBuilderDoesNotAdvertiseFirecrackerProfile(t *testing.T) {
	cfg := lifecycleConfig(t, FakeBuilder{})
	cfg.Firecracker = &FirecrackerBuildConfig{
		Helper: "/builder-helper", Envd: "/envd", Source: "/recipe",
		VolumeSlots: 2, Balloon: &firecracker.BalloonConfig{}, Vsock: true,
	}
	m := newLifecycleManager(t, cfg, nil)
	got, err := m.BuilderProfile(t.Context())
	if want := (BuilderProfile{Arch: runtime.GOARCH}); err != nil || got != want {
		t.Fatalf("fake builder profile = %+v, %v; want %+v", got, err, want)
	}
}

func TestManagerConcurrencyAndRequestCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan string, 2)
		release := make(chan struct{}, 2)
		cfg := lifecycleConfig(t, lifecycleBuilderFunc(func(ctx context.Context, req BuildRequest, logf func(string)) (BuildArtifact, error) {
			started <- req.Spec.TemplateID
			select {
			case <-ctx.Done():
				return BuildArtifact{}, ctx.Err()
			case <-release:
				return FakeBuilder{}.Build(ctx, req, logf)
			}
		}))
		m := newLifecycleManager(t, cfg, nil)
		requestCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := startLifecycleBuild(t, requestCtx, m, "first")
		if got := <-started; got != "first" {
			t.Fatalf("started %q, want first", got)
		}
		cancel()
		second := startLifecycleBuild(t, t.Context(), m, "second")
		synctest.Wait()
		select {
		case got := <-started:
			t.Fatalf("started %q while the first build held the only slot", got)
		default:
		}
		for _, rec := range []BuildRecord{first, second} {
			if got := lifecycleStatus(t, m, rec, 0); got.Status != "building" {
				t.Fatalf("status for %s = %+v", rec.Spec.TemplateID, got)
			}
		}
		release <- struct{}{}
		synctest.Wait()
		if got := lifecycleStatus(t, m, first, 0); got.Status != "ready" || got.BundleBytes == 0 || got.ManifestSHA256 == "" {
			t.Fatalf("accepted build did not survive request cancellation: %+v", got)
		}
		select {
		case got := <-started:
			if got != "second" {
				t.Fatalf("started %q, want second", got)
			}
		default:
			t.Fatal("queued build did not acquire the released slot")
		}
		release <- struct{}{}
		synctest.Wait()
		if got := lifecycleStatus(t, m, second, 0); got.Status != "ready" {
			t.Fatalf("queued build status = %+v", got)
		}
		requireEmptyBuildWorkspace(t, cfg)
	})
}

func TestManagerStreamsBoundedLogs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := lifecycleConfig(t, lifecycleBuilderFunc(func(ctx context.Context, _ BuildRequest, logf func(string)) (BuildArtifact, error) {
			for i := range 2004 {
				logf(fmt.Sprintf("line %04d", i))
			}
			time.Sleep(time.Second)
			logf(strings.Repeat("x", 8192) + "\r\nlast line\n")
			<-ctx.Done()
			return BuildArtifact{}, ctx.Err()
		}))
		m := newLifecycleManager(t, cfg, nil)
		firstLogTime := time.Now().UTC()
		rec := startLifecycleBuild(t, t.Context(), m, "logs")
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		logs := lifecycleStatus(t, m, rec, 0)
		if logs.Status != "building" || logs.LogOffset != 6 || len(logs.Logs) != 2000 || logs.Logs[0] != "line 0006" {
			t.Fatalf("while building: status %q, log offset %d, count %d", logs.Status, logs.LogOffset, len(logs.Logs))
		}
		page := lifecycleStatus(t, m, rec, 2003)
		if page.LogOffset != 2003 || !slices.Equal(page.Logs, []string{"line 2003", strings.Repeat("x", 4096), "last line"}) {
			t.Fatalf("paged log offset %d, count %d", page.LogOffset, len(page.Logs))
		}
		secondLogTime := firstLogTime.Add(time.Second)
		if !slices.Equal(page.LogTimes, []time.Time{firstLogTime, secondLogTime, secondLogTime}) {
			t.Fatalf("paged timestamps = %v", page.LogTimes)
		}
		page.Logs[0], page.LogTimes[0] = "mutated by caller", time.Time{}
		if got := lifecycleStatus(t, m, rec, 2003); got.Logs[0] != "line 2003" || got.LogTimes[0] != firstLogTime {
			t.Fatalf("changing returned logs corrupted stored logs: %q %v", got.Logs[0], got.LogTimes[0])
		}
		if end := lifecycleStatus(t, m, rec, 2007); end.LogOffset != 2006 || len(end.Logs) != 0 {
			t.Fatalf("offset after end: %d, %d logs", end.LogOffset, len(end.Logs))
		}
	})
}

func TestManagerReadyRecordsAreDetachedAndDeletionReleasesNames(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nodes := []string{"node-a"}
		syncErrors := map[string]string{"node-b": "offline"}
		called := make(chan BuildRecord, 1)
		syncRelease := make(chan struct{})
		cfg := lifecycleConfig(t, FakeBuilder{OnBuild: func(req BuildRequest) {
			if req.Spec.TemplateID == "owned" && req.Spec.BuildArgs["APP"] != "original" {
				t.Error("builder did not receive detached execution inputs")
			}
			req.Spec.BuildArgs["APP"] = "builder change"
			req.Spec.Tags[0] = "builder-change"
		}})
		m := newLifecycleManager(t, cfg, func(ctx context.Context, rec BuildRecord) ([]string, map[string]string, error) {
			called <- rec
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-syncRelease:
				return nodes, syncErrors, nil
			}
		})
		store, err := OpenStore(cfg.Store)
		if err != nil {
			t.Fatal(err)
		}
		spec := BuildSpec{
			TemplateID: "owned", Alias: "shortcut", BaseImage: "alpine",
			BuildArgs: map[string]string{"APP": "original"}, Tags: []string{"original"},
		}
		rec, err := m.StartBuild(t.Context(), spec)
		if err != nil {
			t.Fatal(err)
		}
		spec.BuildArgs["APP"], spec.Tags[0] = "request change", "request-change"
		if rec.Spec.BuildArgs != nil || !rec.Spec.HasBuildArgs {
			t.Fatal("start response did not scrub build arguments")
		}
		rec.Spec.Tags[0] = "response-change"
		synctest.Wait()
		select {
		case candidate := <-called:
			manifest, err := store.GetManifest(t.Context(), rec.Spec.TemplateID, rec.BuildID)
			if err != nil || candidate.ManifestSHA256 != manifest.ManifestSHA256 || candidate.BundleSHA256 != manifest.BundleSHA256 {
				t.Fatalf("hook called before bundle publication: candidate %+v, store error %v", candidate, err)
			}
			if candidate.Spec.BuildArgs != nil || !candidate.Spec.HasBuildArgs || !slices.Equal(candidate.Spec.Tags, []string{"original"}) {
				t.Fatalf("input or builder mutation escaped to the hook: %+v", candidate.Spec)
			}
			candidate.Spec.Tags[0] = "hook-change"
		default:
			t.Fatalf("sync hook was not called: %+v", lifecycleStatus(t, m, rec, 0))
		}
		if got := lifecycleStatus(t, m, rec, 0); got.Status != "building" || got.ManifestSHA256 == "" || got.BundleSHA256 == "" || got.BundleBytes == 0 {
			t.Fatalf("incorrect publication state during sync: %+v", got)
		}
		if _, err := m.ResolveAlias(t.Context(), "shortcut"); !errors.Is(err, ErrNotReady) {
			t.Fatalf("unsynced template alias: %v", err)
		}
		if err := m.DeleteTemplate(t.Context(), "owned"); !errors.Is(err, ErrBuildInProgress) {
			t.Fatalf("delete before sync finished = %v", err)
		}
		for _, conflict := range []BuildSpec{
			{TemplateID: "other", Alias: "owned"}, {TemplateID: "shortcut", Alias: "other"},
			{TemplateID: "owned", Alias: "other"}, {TemplateID: "other", Alias: "shortcut"},
		} {
			conflict.BaseImage = "alpine"
			if _, err := m.StartBuild(t.Context(), conflict); !errors.Is(err, ErrConflict) {
				t.Errorf("conflicting template %s (%s) = %v", conflict.TemplateID, conflict.Alias, err)
			}
		}
		close(syncRelease)
		synctest.Wait()
		nodes[0], syncErrors["node-b"] = "changed", "changed"
		got, err := m.GetLatestBuild(t.Context(), "owned")
		if err != nil || got.Status != "ready" || !slices.Equal(got.SyncedNodes, []string{"node-a"}) || got.SyncErrors["node-b"] != "offline" || got.FinishedAt.IsZero() || len(got.Logs) == 0 {
			t.Fatalf("ready build = %+v, %v", got, err)
		}
		if got.Spec.BuildArgs != nil || !got.Spec.HasBuildArgs || !slices.Equal(got.Spec.Tags, []string{"original"}) {
			t.Fatalf("callback mutation escaped to stored spec: %+v", got.Spec)
		}
		got.SyncedNodes[0], got.SyncErrors["node-b"] = "caller change", "caller change"
		if alias, err := m.ResolveAlias(t.Context(), "shortcut"); err != nil || alias.Spec.TemplateID != "owned" {
			t.Fatalf("ready alias = %+v, %v", alias, err)
		}
		if list, err := m.ListTemplates(t.Context()); err != nil || len(list) != 1 || list[0].BuildID != rec.BuildID || len(list[0].Logs) > 0 || list[0].SyncedNodes[0] != "node-a" || list[0].SyncErrors["node-b"] != "offline" {
			t.Fatalf("template listing = %+v, %v", list, err)
		}
		if err := m.DeleteTemplate(t.Context(), "owned"); err != nil {
			t.Fatal(err)
		}
		if _, err := store.GetManifest(t.Context(), "owned", rec.BuildID); err == nil {
			t.Fatal("deleted build is still published")
		}
		if _, err := m.GetTemplate(t.Context(), "owned"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("deleted template lookup = %v", err)
		}
		if _, err := m.ResolveAlias(t.Context(), "shortcut"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("deleted alias lookup: %v", err)
		}
		if _, err := m.StartBuild(t.Context(), BuildSpec{TemplateID: "shortcut", Alias: "owned", BaseImage: "alpine", BuildArgs: map[string]string{"APP": "next"}, Tags: []string{"next"}}); err != nil {
			t.Fatalf("deletion did not release both names: %v", err)
		}
	})
}

func TestManagerRejectsBuildFailuresBeforePublication(t *testing.T) {
	for _, tc := range []struct {
		name   string
		build  Builder
		reason string
	}{
		{"builder error", FakeBuilder{FailFunc: func(BuildRequest) error { return errors.New("fixture build failed") }}, "fixture build failed"},
		{"wrong geometry", lifecycleBuilderFunc(func(ctx context.Context, req BuildRequest, logf func(string)) (BuildArtifact, error) {
			req.Spec.DiskSizeMB++
			return FakeBuilder{}.Build(ctx, req, logf)
		}), "geometry"},
		{"wrong manifest", lifecycleBuilderFunc(func(ctx context.Context, req BuildRequest, logf func(string)) (BuildArtifact, error) {
			artifact, err := FakeBuilder{}.Build(ctx, req, logf)
			artifact.Manifest.EnvdSHA256 = strings.Repeat("a", 64)
			return artifact, err
		}), "packed template manifest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := lifecycleConfig(t, tc.build)
				called := false
				m := newLifecycleManager(t, cfg, func(context.Context, BuildRecord) ([]string, map[string]string, error) {
					called = true
					return nil, nil, nil
				})
				rec := startLifecycleBuild(t, t.Context(), m, "failed")
				synctest.Wait()
				got := lifecycleStatus(t, m, rec, 0)
				if got.Status != "error" || len(got.Logs) == 0 || !strings.Contains(got.Error, tc.reason) || got.FinishedAt.IsZero() || called {
					t.Fatalf("failed build = %+v, sync called = %t", got, called)
				}
				store, err := OpenStore(cfg.Store)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := store.GetManifest(t.Context(), "failed", rec.BuildID); err == nil {
					t.Fatal("failed build was published")
				}
				requireEmptyBuildWorkspace(t, cfg)
				if err := m.DeleteTemplate(t.Context(), "failed"); err != nil {
					t.Fatalf("delete unpublished failed build: %v", err)
				}
			})
		})
	}
}

func TestManagerAutoSyncAndFatalSyncError(t *testing.T) {
	for _, auto := range []bool{false, true} {
		t.Run(fmt.Sprintf("auto=%t", auto), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := lifecycleConfig(t, FakeBuilder{})
				cfg.AutoSyncNodes = &auto
				m := newLifecycleManager(t, cfg, func(context.Context, BuildRecord) ([]string, map[string]string, error) {
					return []string{"node-a"}, nil, errors.New("router refresh failed")
				})
				rec := startLifecycleBuild(t, t.Context(), m, "offline")
				synctest.Wait()
				got := lifecycleStatus(t, m, rec, 0)
				if !auto && (got.Status != "ready" || len(got.SyncedNodes) != 0) {
					t.Fatalf("auto sync disabled: %+v", got)
				}
				if auto && (got.Status != "error" || !strings.Contains(got.Error, "router refresh failed") || !slices.Equal(got.SyncedNodes, []string{"node-a"})) {
					t.Fatalf("auto sync failure: %+v", got)
				}
				store, err := OpenStore(cfg.Store)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := store.GetManifest(t.Context(), "offline", rec.BuildID); err != nil {
					t.Fatalf("published artifact should remain available until explicit deletion: %v", err)
				}
				requireEmptyBuildWorkspace(t, cfg)
			})
		})
	}
}

func TestManagerStorageErrorsKeepNamespaceSafe(t *testing.T) {
	for _, failPublish := range []bool{false, true} {
		t.Run(fmt.Sprintf("publish=%t", failPublish), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := lifecycleConfig(t, FakeBuilder{})
				called := false
				m := newLifecycleManager(t, cfg, func(context.Context, BuildRecord) ([]string, map[string]string, error) {
					called = true
					return nil, nil, nil
				})
				storePath := cfg.Store.LocalDir
				backup := storePath + "-backup"
				disableStore := func() {
					if err := os.Rename(storePath, backup); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(storePath, []byte("not a directory"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				if failPublish {
					disableStore()
				}
				rec := startLifecycleBuild(t, t.Context(), m, "stored")
				synctest.Wait()
				got := lifecycleStatus(t, m, rec, 0)
				if failPublish {
					if got.Status != "error" || !strings.Contains(got.Error, "publish template bundle") || called {
						t.Fatalf("publication failure = %+v, sync called = %t", got, called)
					}
				} else {
					if got.Status != "ready" || !called {
						t.Fatalf("build did not publish before deletion test: %+v", got)
					}
					disableStore()
				}
				if err := m.DeleteTemplate(t.Context(), "stored"); err == nil {
					t.Fatal("deletion reported success with an inaccessible store")
				}
				if _, err := m.StartBuild(t.Context(), BuildSpec{TemplateID: "other", Alias: "stored", BaseImage: "alpine"}); !errors.Is(err, ErrConflict) {
					t.Fatalf("failed deletion released the namespace: %v", err)
				}
				if present, err := m.GetTemplate(t.Context(), "stored"); err != nil || present.BuildID != rec.BuildID || present.Status != StatusDeleting {
					t.Fatalf("uncertain bundle deletion must stay unpublished: %+v, %v", present, err)
				}
				if err := os.Remove(storePath); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(backup, storePath); err != nil {
					t.Fatal(err)
				}
				if err := m.DeleteTemplate(t.Context(), "stored"); err != nil {
					t.Fatalf("delete after store recovery: %v", err)
				}
				requireEmptyBuildWorkspace(t, cfg)
			})
		})
	}
}

func sharedBaseLifecycleConfig(t *testing.T, breakPack bool) (Config, *BaseStore, string) {
	t.Helper()
	cfg := lifecycleConfig(t, nil)
	dir := filepath.Dir(cfg.WorkDir)
	cfg.Firecracker = &FirecrackerBuildConfig{
		Helper: "/helper", Envd: "/envd", Source: "/source",
		BaseStoreDir: filepath.Join(dir, "bases"), BaseImageDiskPath: filepath.Join(dir, "source.ext4"),
	}
	base := []byte("shared root filesystem")
	if err := os.WriteFile(cfg.Firecracker.BaseImageDiskPath, base, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenBaseStore(cfg.Firecracker.BaseStoreDir)
	if err != nil {
		t.Fatal(err)
	}
	digest := fixtureBundleDigest(base)
	builder := &FirecrackerBuilder{config: *cfg.Firecracker, baseStore: store}
	cfg.Builder = lifecycleBuilderFunc(func(ctx context.Context, req BuildRequest, logf func(string)) (BuildArtifact, error) {
		return builder.withBaseImage(ctx, buildBaseHolder(req.Spec.TemplateID, req.BuildID), func(string) (BuildArtifact, error) {
			a, err := (FakeBuilder{}).Build(ctx, req, logf)
			if err != nil {
				return BuildArtifact{}, err
			}
			a.Manifest.BaseImageSHA256 = digest
			if err := writeFixtureTemplateManifest(a.Dir, a.Manifest); err != nil {
				return BuildArtifact{}, err
			}
			if breakPack {
				if err := os.Remove(filepath.Join(a.Dir, "snapshot.state")); err != nil {
					return BuildArtifact{}, err
				}
			}
			return a, nil
		})
	})
	return cfg, store, digest
}

func requireBaseGC(t *testing.T, store *BaseStore, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got, err := store.GCUnreferencedBases(t.Context()); err != nil || !slices.Equal(got, want) {
		t.Fatalf("base GC = %v, %v; want %v", got, err, want)
	}
}

func TestManagerReleasesBaseOnFailedPublication(t *testing.T) {
	for _, step := range []string{"pack", "publish"} {
		t.Run(step, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg, bases, digest := sharedBaseLifecycleConfig(t, step == "pack")
				m := newLifecycleManager(t, cfg, nil)
				if step == "publish" {
					if err := os.Remove(cfg.Store.LocalDir); err != nil {
						t.Fatal(err)
					}
				}
				rec := startLifecycleBuild(t, t.Context(), m, "failed")
				synctest.Wait()
				got := lifecycleStatus(t, m, rec, 0)
				if got.Status != StatusError || !strings.Contains(got.Error, step+" template bundle") || got.ManifestSHA256 != "" {
					t.Fatalf("expected failed %s before publication: %+v", step, got)
				}
				requireBaseGC(t, bases, digest)
			})
		})
	}
}

type baseLifecycleMetadata struct {
	*memoryMetadata
	completeErr error
}

func (s *baseLifecycleMetadata) CompleteTemplateDelete(ctx context.Context, rec BuildRecord) error {
	if s.completeErr != nil {
		return s.completeErr
	}
	return s.memoryMetadata.CompleteTemplateDelete(ctx, rec)
}

func TestPublishedBaseSurvivesDeletionRetryAndRestart(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%t", legacy), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				cfg, bases, digest := sharedBaseLifecycleConfig(t, false)
				metadata := &baseLifecycleMetadata{memoryMetadata: &memoryMetadata{
					names: make(map[string]*BuildRecord), deletingActive: make(map[string]bool),
				}}
				m, err := NewManager(cfg, metadata, nil, func(context.Context, BuildRecord) error {
					return MarkDeleteNoEffect(ErrTemplateInUse)
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = m.Close() })
				rec := startLifecycleBuild(t, ctx, m, "published")
				synctest.Wait()
				got := lifecycleStatus(t, m, rec, 0)
				manifest, err := m.store.GetManifest(ctx, rec.Spec.TemplateID, rec.BuildID)
				if got.Status != StatusReady || err != nil || manifest.TemplateManifest.BaseImageSHA256 != digest {
					t.Fatalf("shared base publication: status %q (%s), manifest %+v, %v", got.Status, got.Error, manifest, err)
				}
				if legacy {
					// Model an existing installation with the old pin naming.
					if err := bases.PinTemplate(digest, rec.Spec.TemplateID); err != nil {
						t.Fatal(err)
					}
					if err := bases.setPin(digest, templateBuildPinKind, buildBaseHolder(rec.Spec.TemplateID, rec.BuildID), false); err != nil {
						t.Fatal(err)
					}
				}
				requireBaseGC(t, bases)
				if err := m.DeleteTemplate(ctx, rec.Spec.TemplateID); !errors.Is(err, ErrTemplateInUse) {
					t.Fatalf("expected node to refuse deletion: %v", err)
				}
				requireBaseGC(t, bases)
				m.onDelete = nil
				failure := errors.New("metadata unavailable")
				metadata.completeErr = failure
				if err := m.DeleteTemplate(ctx, rec.Spec.TemplateID); !errors.Is(err, failure) {
					t.Fatalf("expected metadata deletion failure: %v", err)
				}
				if _, err := m.store.GetManifest(ctx, rec.Spec.TemplateID, rec.BuildID); !errors.Is(err, ErrNotFound) {
					t.Fatalf("bundle should already be gone: %v", err)
				}
				requireBaseGC(t, bases)
				_ = m.Close()

				// Recovery must not read the old bundle or reimport the current
				// configured source to discover the base of this deletion.
				if err := os.Remove(cfg.Firecracker.BaseImageDiskPath); err != nil {
					t.Fatal(err)
				}
				metadata.completeErr = nil
				restarted, err := NewManager(cfg, metadata, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = restarted.Close() })
				requireBaseGC(t, bases)
				if err := restarted.DeleteTemplate(ctx, rec.Spec.TemplateID); err != nil {
					t.Fatal(err)
				}
				requireBaseGC(t, bases, digest)
			})
		})
	}
}

func TestManagerRecoversOnlyAbandonedBuildBasePins(t *testing.T) {
	ctx := t.Context()
	cfg, bases, _ := sharedBaseLifecycleConfig(t, false)
	metadata := &memoryMetadata{names: make(map[string]*BuildRecord), deletingActive: make(map[string]bool)}
	var abandoned []string
	for _, tc := range []struct {
		id, build, status string
		committed         bool
		collect           bool
	}{
		{"deleted", "gone", "", false, true},
		{"shared", "previous", "", false, true},
		{"shared", "replacement", StatusError, true, false},
		{"interrupted", "before-publication", StatusError, false, true},
		{"active", "other-controller", StatusBuilding, false, false},
	} {
		source := filepath.Join(filepath.Dir(cfg.WorkDir), tc.build+".ext4")
		data := []byte(tc.build)
		digest := fixtureBundleDigest(data)
		if err := os.WriteFile(source, data, 0600); err != nil {
			t.Fatal(err)
		}
		spec := BuildSpec{TemplateID: tc.id, Alias: tc.id, BaseImage: "alpine"}
		if tc.status != "" {
			rec := BuildRecord{Spec: spec, BuildID: tc.build, Status: StatusBuilding}
			if err := metadata.ReserveTemplate(ctx, rec); err != nil {
				t.Fatal(err)
			}
			if tc.status != StatusBuilding {
				rec.Status = tc.status
				if tc.committed {
					rec.ManifestSHA256 = digest
				}
				if err := metadata.UpdateTemplateBuild(ctx, rec); err != nil {
					t.Fatal(err)
				}
			}
		}
		b := &FirecrackerBuilder{config: FirecrackerBuildConfig{BaseImageDiskPath: source}, baseStore: bases}
		if _, err := b.withBaseImage(ctx, buildBaseHolder(spec.TemplateID, tc.build), func(string) (BuildArtifact, error) {
			a := BuildArtifact{}
			a.Manifest.BaseImageSHA256 = digest
			return a, nil
		}); err != nil {
			t.Fatal(err)
		}
		if tc.collect {
			abandoned = append(abandoned, digest)
		}
	}
	requireBaseGC(t, bases)
	m, err := NewManager(cfg, metadata, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	requireBaseGC(t, bases, abandoned...)
}

func TestManagerDeleteRequiresProofToRepublish(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		m := newLifecycleManager(t, lifecycleConfig(t, FakeBuilder{}), nil)
		startLifecycleBuild(t, ctx, m, "runtime")
		synctest.Wait()
		for _, tc := range []struct {
			err  error
			want string
		}{
			{MarkDeleteNoEffect(ErrTemplateInUse), StatusReady},
			{ErrTemplateInUse, StatusDeleting},
			{MarkDeleteNoEffect(ErrTemplateInUse), StatusDeleting},
		} {
			m.onDelete = func(ctx context.Context, rec BuildRecord) error {
				if _, err := m.metadata.BeginTemplateDelete(ctx, rec.Spec.TemplateID); !errors.Is(err, ErrConflict) {
					t.Fatalf("concurrent delete: %v", err)
				}
				return tc.err
			}
			if err := m.DeleteTemplate(ctx, "runtime"); !errors.Is(err, ErrTemplateInUse) {
				t.Fatalf("lost removal error: %v", err)
			}
			rec, err := m.GetTemplate(ctx, "runtime")
			if err != nil || rec.Status != tc.want {
				t.Fatalf("status after refusal = %s, %v; want %s", rec.Status, err, tc.want)
			}
			if err := m.metadata.CompleteTemplateDelete(ctx, rec); !errors.Is(err, ErrConflict) {
				t.Fatalf("completion without a lease: %v", err)
			}
		}
		m.onDelete = nil
		if err := m.DeleteTemplate(ctx, "runtime"); err != nil {
			t.Fatal(err)
		}
		if _, err := m.GetTemplate(ctx, "runtime"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("retry left metadata: %v", err)
		}
	})
}

func TestManagerBuildTimeoutCancelsBuilder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := lifecycleConfig(t, lifecycleBuilderFunc(func(ctx context.Context, _ BuildRequest, _ func(string)) (BuildArtifact, error) {
			<-ctx.Done()
			return BuildArtifact{}, ctx.Err()
		}))
		m := newLifecycleManager(t, cfg, nil)
		rec := startLifecycleBuild(t, t.Context(), m, "timeout")
		synctest.Wait()
		time.Sleep(9 * time.Second)
		if got := lifecycleStatus(t, m, rec, 0); got.Status != "building" {
			t.Fatalf("build stopped before configured timeout: %+v", got)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if got := lifecycleStatus(t, m, rec, 0); got.Status != "error" || !strings.Contains(got.Error, "deadline exceeded") {
			t.Fatalf("deadline did not cancel the build: %+v", got)
		}
		requireEmptyBuildWorkspace(t, cfg)
	})
}

func TestManagerCloseCancelsAndJoinsRunningAndQueuedBuilds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan string, 2)
		canceled := make(chan struct{}, 1)
		finishCleanup := make(chan struct{})
		releaseBuilder := sync.OnceFunc(func() { close(finishCleanup) })
		defer releaseBuilder()
		cfg := lifecycleConfig(t, lifecycleBuilderFunc(func(ctx context.Context, req BuildRequest, _ func(string)) (BuildArtifact, error) {
			started <- req.Spec.TemplateID
			<-ctx.Done()
			canceled <- struct{}{}
			<-finishCleanup
			return BuildArtifact{}, ctx.Err()
		}))
		m := newLifecycleManager(t, cfg, nil)
		running := startLifecycleBuild(t, t.Context(), m, "running")
		if got := <-started; got != "running" {
			t.Fatalf("started %q, want running", got)
		}
		queued := startLifecycleBuild(t, t.Context(), m, "queued")
		closed := make(chan error, 1)
		go func() { closed <- m.Close() }()
		synctest.Wait()
		select {
		case <-canceled:
		default:
			t.Fatal("Close did not cancel the running build")
		}
		select {
		case err := <-closed:
			t.Fatalf("Close returned without joining the active builder: %v", err)
		default:
		}
		if _, err := m.StartBuild(t.Context(), BuildSpec{TemplateID: "late", BaseImage: "alpine"}); !errors.Is(err, ErrDisabled) {
			t.Fatalf("started work after Close: %v", err)
		}
		releaseBuilder()
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		for _, rec := range []BuildRecord{running, queued} {
			if got := lifecycleStatus(t, m, rec, 0); got.Status != "error" || !strings.Contains(got.Error, "context canceled") {
				t.Fatalf("build not terminal after Close: %+v", got)
			}
		}
		select {
		case got := <-started:
			t.Fatalf("Close started queued build %q", got)
		default:
		}
		requireEmptyBuildWorkspace(t, cfg)
		if err := m.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
	})
}

func TestManagerConcurrentIDAndAliasClaimsHaveOneOwner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := lifecycleConfig(t, FakeBuilder{Delay: time.Hour})
		m := newLifecycleManager(t, cfg, nil)
		results := make(chan error, 2)
		for _, spec := range []BuildSpec{
			{TemplateID: "shared", Alias: "first", BaseImage: "alpine"},
			{TemplateID: "second", Alias: "shared", BaseImage: "alpine"},
		} {
			go func() {
				_, err := m.StartBuild(t.Context(), spec)
				results <- err
			}()
		}
		first, second := <-results, <-results
		if first != nil {
			first, second = second, first
		}
		if first != nil || !errors.Is(second, ErrConflict) {
			t.Fatalf("concurrent claims = %v and %v, want one success and one conflict", first, second)
		}
	})
}
