package worker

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

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
)

func dynamicFirecrackerFixture(t *testing.T, legacy bool) *Firecracker {
	t.Helper()
	c, _, _ := multiTemplateConfigFixture(t)
	if legacy {
		c.TemplateDir = c.Templates[1].Dir
		c.Templates = nil
		if err := fctemplate.WriteAppManifest(fctemplate.BuildOptions{Out: c.TemplateDir, StartCmd: "exec /legacy"}); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := loadFCTemplates(c)
	if err != nil {
		t.Fatal(err)
	}
	f := &Firecracker{w: &Worker{config: c}}
	if legacy {
		f.template, f.validatedTemplate, f.validatedIdentity = loaded[0].cacheDir, loaded[0].manifest, loaded[0].identity
		f.w.templateManifest = loaded[0].appManifest
	} else {
		f.templates = make(map[string]fcValidatedTemplate, len(loaded))
		for _, entry := range loaded {
			f.templates[entry.id] = entry
			f.templateOrder = append(f.templateOrder, entry.id)
		}
	}
	return f
}

func dynamicFCTemplate(t *testing.T, f *Firecracker, id string) (TemplateConfig, fctemplate.Manifest) {
	t.Helper()
	c := f.w.config
	dir, m := buildFCTemplateDir(t, c.Firecracker, c.Kernel, 2, 256, 1, "envd-online", "mem-online", "state-online", nil)
	return TemplateConfig{ID: id, Dir: dir, CPUCount: m.VCPUs, MemoryMB: m.MemMiB, DiskSizeMB: m.DiskSizeMB}, m
}

func dynamicFCInstance(spec TemplateConfig) core.Instance {
	return core.Instance{
		ID: "sandbox", TemplateID: spec.ID, CPUCount: spec.CPUCount, MemoryMB: spec.MemoryMB, DiskSizeMB: spec.DiskSizeMB,
		StorageMode: "none", AccessToken: strings.Repeat("a", 32), Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24983}},
	}
}

func TestFirecrackerRegisterAndUnregisterTemplate(t *testing.T) {
	for _, mode := range []string{"legacy", "multi"} {
		t.Run(mode, func(t *testing.T) {
			legacy := mode == "legacy"
			f := dynamicFirecrackerFixture(t, legacy)
			spec, m := dynamicFCTemplate(t, f, "online")
			if err := fctemplate.WriteAppManifest(fctemplate.BuildOptions{Out: spec.Dir, StartCmd: "exec /online"}); err != nil {
				t.Fatal(err)
			}
			identity, err := m.Identity()
			if err != nil {
				t.Fatal(err)
			}
			meta, err := f.RegisterTemplate(t.Context(), spec)
			if err != nil || meta.ID != spec.ID || meta.ManifestSHA256 != identity || meta.Profile.MemoryMB != spec.MemoryMB || meta.Launch == nil {
				t.Fatalf("register = %+v, %v", meta, err)
			}
			cache := filepath.Join(f.w.config.Home, "snapshots", "template-"+identity)
			if err := m.ValidateArtifacts(cache); err != nil {
				t.Fatalf("published artifacts: %v", err)
			}
			var ids []string
			for _, entry := range f.TemplateCatalog() {
				ids = append(ids, entry.ID)
			}
			want := []string{"large", "online", "small"}
			if legacy {
				want = []string{"", "online"}
			}
			if !slices.Equal(ids, want) {
				t.Fatalf("catalog IDs = %q, want %q", ids, want)
			}
			if err := f.validateInstance(dynamicFCInstance(spec)); err != nil {
				t.Fatalf("registered template geometry rejected: %v", err)
			}
			launch, err := f.appManifestFor(spec.ID)
			if err != nil || launch.Launch == nil || !slices.Equal(launch.Launch.Command, []string{"/bin/sh", "-c", "exec /online"}) {
				t.Fatalf("registered launch = %+v, %v", launch.Launch, err)
			}
			baseline := TemplateConfig{ID: "small", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1}
			if legacy {
				baseline.ID = "configured-default"
				legacyLaunch, err := f.appManifestFor(baseline.ID)
				if err != nil || legacyLaunch.Launch == nil || !slices.Equal(legacyLaunch.Launch.Command, []string{"/bin/sh", "-c", "exec /legacy"}) {
					t.Fatalf("legacy launch lost: %+v, %v", legacyLaunch.Launch, err)
				}
				if err := f.UnregisterTemplate(""); err == nil || !strings.Contains(err.Error(), "static") {
					t.Fatalf("unregister legacy template = %v", err)
				}
			}
			if err := f.validateInstance(dynamicFCInstance(baseline)); err != nil {
				t.Fatalf("baseline disappeared after online registration: %v", err)
			}
			if err := f.UnregisterTemplate(spec.ID); err != nil {
				t.Fatal(err)
			}
			if err := f.validateInstance(dynamicFCInstance(spec)); err == nil {
				t.Fatal("removed template still accepted with its old geometry")
			}
			for _, entry := range f.TemplateCatalog() {
				if entry.ID == spec.ID {
					t.Fatalf("removed template still in catalog: %+v", entry)
				}
			}
		})
	}
}

func TestFirecrackerDynamicTemplateSuspension(t *testing.T) {
	for _, mode := range []string{"legacy", "multi"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f := dynamicFirecrackerFixture(t, mode == "legacy")
			spec, m := dynamicFCTemplate(t, f, "online")
			meta, err := f.RegisterTemplate(ctx, spec)
			fcMust(t, err)
			i := dynamicFCInstance(spec)
			cache := filepath.Join(f.w.config.Home, "snapshots", "template-"+meta.ManifestSHA256)
			vm := f.vmDir(i.ID)
			fcMust(t, os.Mkdir(vm, 0700))
			fcSparseDisk(t, filepath.Join(vm, "rootfs.ext4"), m.RootfsBytes)

			// Both fresh starts and Full restores must rebase the next
			// hibernation on the online image, not the boot-time default.
			entry, ok := f.pinTemplate(i.TemplateID)
			if !ok {
				t.Fatal("registered template missing")
			}
			defer f.releaseTemplate(entry.cache)
			for _, snap := range []*core.Snapshot{nil, {ID: "captured"}} {
				fcMust(t, f.recordVMOrigin(i, snap, filepath.Join(cache, "snapshot.mem"), nil, entry))
				origin, err := f.readVMOrigin(i.ID)
				fcMust(t, err)
				if origin.BaseSnapshotID != filepath.Base(cache) || origin.BaseMemSHA256 != m.SnapshotMemSHA256 || origin.BaseRootfsSHA256 != m.RootfsSHA256 {
					t.Fatalf("wrong online hibernation base: %+v", origin)
				}
			}
			runtime := runtimeIdentityForManifest(m)
			fcMust(t, f.TemplateCheckpointCompatible(i.TemplateID, runtime))
			if dir, ok := f.LocalIncrementalBaseDir(ctx, filepath.Base(cache), i.TemplateID, runtime); !ok || dir != cache {
				t.Fatalf("online restore base = %q, %v; want %q", dir, ok, cache)
			}
		})
	}
}

func TestFirecrackerRegisterRejectsInvalidOrStaticTemplate(t *testing.T) {
	f := dynamicFirecrackerFixture(t, false)
	spec, m := dynamicFCTemplate(t, f, "online")
	if err := f.UnregisterTemplate("large"); err == nil || !strings.Contains(err.Error(), "static") {
		t.Fatalf("unregister static = %v", err)
	}
	static := spec
	static.ID = "large"
	if _, err := f.RegisterTemplate(t.Context(), static); err == nil || !strings.Contains(err.Error(), "static") {
		t.Fatalf("overwrite static = %v", err)
	}
	for name, edit := range map[string]func(*TemplateConfig){
		"identifier": func(s *TemplateConfig) { s.ID = "../online" },
		"path":       func(s *TemplateConfig) { s.Dir += "/." },
		"geometry":   func(s *TemplateConfig) { s.CPUCount++ },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := spec
			edit(&invalid)
			if _, err := f.RegisterTemplate(t.Context(), invalid); err == nil {
				t.Fatalf("invalid template registered: %+v", invalid)
			}
		})
	}
	for name, tamper := range map[string]func(*fctemplate.Manifest){
		"firecracker pin": func(m *fctemplate.Manifest) { m.FirecrackerSHA256 = strings.Repeat("0", 64) },
		"kernel pin":      func(m *fctemplate.Manifest) { m.KernelSHA256 = strings.Repeat("0", 64) },
		"artifact pin":    func(m *fctemplate.Manifest) { m.SnapshotMemSHA256 = strings.Repeat("0", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := m
			tamper(&bad)
			writeFCTemplateManifest(t, spec.Dir, bad)
			if _, err := f.RegisterTemplate(t.Context(), spec); err == nil || !strings.Contains(err.Error(), "mismatch") {
				t.Fatalf("register SHA-256 mismatch = %v", err)
			}
			identity, err := bad.Identity()
			if err != nil {
				t.Fatal(err)
			}
			cache := filepath.Join(f.w.config.Home, "snapshots", "template-"+identity)
			if _, err = os.Lstat(cache); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid template left cache %q: %v", cache, err)
			}
		})
	}
	catalog := f.TemplateCatalog()
	if len(catalog) != 2 || catalog[0].ID != "large" || catalog[0].Profile.MemoryMB != 1024 || catalog[1].ID != "small" {
		t.Fatalf("rejected operations changed the catalog: %+v", catalog)
	}
}

func TestFirecrackerDynamicTemplateCatalogCapCountsLegacy(t *testing.T) {
	f := dynamicFirecrackerFixture(t, true)
	spec, _ := dynamicFCTemplate(t, f, "online")
	src, unpack := packWorkerTemplate(t, spec)
	for i := 1; i < MaxTemplates; i++ {
		src.ID = fmt.Sprintf("online-%02d", i)
		if _, err := f.InstallTemplateBundle(t.Context(), src, unpack); err != nil {
			t.Fatalf("register %q: %v", src.ID, err)
		}
	}
	src.ID = "overflow"
	if _, err := f.InstallTemplateBundle(t.Context(), src, nil); err == nil || !strings.Contains(err.Error(), "full") {
		t.Fatalf("catalog overflow = %v", err)
	}
	if err := f.UnregisterTemplate("online-01"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.InstallTemplateBundle(t.Context(), src, nil); err != nil {
		t.Fatalf("vacated catalog slot could not be used: %v", err)
	}
}

func TestFirecrackerDynamicTemplatesConcurrentReaders(t *testing.T) {
	f := dynamicFirecrackerFixture(t, false)
	spec, _ := dynamicFCTemplate(t, f, "online")
	changing := dynamicFCInstance(spec)
	stable := dynamicFCInstance(TemplateConfig{ID: "small", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1})
	ctx, cancel := context.WithCancel(t.Context())
	var readers sync.WaitGroup
	defer func() { cancel(); readers.Wait() }()
	started := make(chan struct{}, 2)
	for range 2 {
		readers.Go(func() {
			started <- struct{}{}
			for ctx.Err() == nil {
				catalog := f.TemplateCatalog()
				if len(catalog) < 2 || len(catalog) > 3 || catalog[0].ID != "large" || catalog[len(catalog)-1].ID != "small" || len(catalog) == 3 && catalog[1].ID != spec.ID {
					t.Errorf("inconsistent catalog: %+v", catalog)
					return
				}
				if err := f.validateInstance(stable); err != nil {
					t.Errorf("static template rejected: %v", err)
					return
				}
				if err := f.validateInstance(changing); err != nil && err.Error() != "unknown Firecracker template" {
					t.Errorf("wrong outcome for dynamic instance: %v", err)
					return
				}
				runtime.Gosched()
			}
		})
	}
	<-started
	<-started
	for range 6 {
		if _, err := f.RegisterTemplate(ctx, spec); err != nil {
			t.Fatal(err)
		}
		if err := f.UnregisterTemplate(spec.ID); err != nil {
			t.Fatal(err)
		}
	}
}
