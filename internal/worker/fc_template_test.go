package worker

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func fcSparseDisk(t testing.TB, path string, size int64) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}

func writeFCTemplateManifest(t testing.TB, dir string, m fctemplate.Manifest) {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "template.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
}

func fcTemplateFixture(t testing.TB, diskMiB int) (Config, fctemplate.Manifest) {
	t.Helper()
	dir := t.TempDir()
	c := Config{Home: filepath.Join(t.TempDir(), "home"), TemplateDir: dir, Firecracker: filepath.Join(dir, "firecracker"), Kernel: filepath.Join(dir, "kernel"), CPUCount: 1, MemoryMB: 512, DiskSizeMB: diskMiB, OperationTimeoutSeconds: 2}
	for path, body := range map[string]string{c.Firecracker: "vmm", c.Kernel: "kernel", filepath.Join(dir, "snapshot.mem"): "memory", filepath.Join(dir, "snapshot.state"): "state"} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fcSparseDisk(t, filepath.Join(dir, "rootfs.ext4"), int64(diskMiB)*fctemplate.MiB)
	m := fctemplate.Manifest{Schema: fctemplate.Schema, VCPUs: c.CPUCount, MemMiB: c.MemoryMB, DiskSizeMB: diskMiB, DrivePath: firecracker.JailDisk, FirecrackerSHA256: digestBytes([]byte("vmm")), KernelSHA256: digestBytes([]byte("kernel")), EnvdSHA256: digestBytes([]byte("envd"))}
	var err error
	m, err = m.Measure(dir)
	if err != nil {
		t.Fatal(err)
	}
	writeFCTemplateManifest(t, dir, m)
	return c, m
}

func TestFirecrackerCacheBindsCompleteRestoreIdentity(t *testing.T) {
	for _, change := range []string{"snapshot.mem", "snapshot.state", "cpu", "memory", "kernel", "envd"} {
		t.Run(change, func(t *testing.T) {
			c, m := fcTemplateFixture(t, 1)
			_, first, err := loadFCTemplate(c)
			if err != nil {
				t.Fatal(err)
			}
			if !firecracker.ValidSnapshotID(filepath.Base(first)) {
				t.Fatalf("published cache identity cannot cross driver/helper snapshot validation: %s", first)
			}
			switch change {
			case "cpu":
				c.CPUCount++
				m.VCPUs++
			case "memory":
				c.MemoryMB++
				m.MemMiB++
			case "kernel":
				if err = os.WriteFile(c.Kernel, []byte("other kernel"), 0600); err != nil {
					t.Fatal(err)
				}
				m.KernelSHA256 = digestBytes([]byte("other kernel"))
			case "envd":
				m.EnvdSHA256 = digestBytes([]byte("other envd"))
			default:
				if err = os.WriteFile(filepath.Join(c.TemplateDir, change), []byte("other"), 0600); err != nil {
					t.Fatal(err)
				}
				m, err = m.Measure(c.TemplateDir)
				if err != nil {
					t.Fatal(err)
				}
			}
			writeFCTemplateManifest(t, c.TemplateDir, m)
			actual, second, err := loadFCTemplate(c)
			if err != nil {
				t.Fatal(err)
			}
			if first == second || actual != m {
				t.Fatalf("distinct complete template reused old cache: first=%s second=%s", first, second)
			}
			if err = validateFCCache(second, m); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFirecrackerCacheRefusesIncompleteOrCorruptEntry(t *testing.T) {
	for _, member := range []string{"template.json", "rootfs.ext4", "snapshot.mem", "snapshot.state"} {
		for _, corruption := range []string{"missing", "same-size-bytes", "wrong-size", "symlink"} {
			t.Run(member+"/"+corruption, func(t *testing.T) {
				c, _ := fcTemplateFixture(t, 1)
				_, cache, err := loadFCTemplate(c)
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(cache, member)
				original, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.Remove(path); err != nil {
					t.Fatal(err)
				}
				switch corruption {
				case "same-size-bytes":
					err = os.WriteFile(path, []byte(strings.Repeat("x", len(original))), 0600)
				case "wrong-size":
					err = os.WriteFile(path, []byte("x"), 0600)
				case "symlink":
					err = os.Symlink(filepath.Join(c.TemplateDir, member), path)
				}
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err = loadFCTemplate(c); err == nil {
					t.Fatal("reused an incomplete or corrupt cached restore artifact")
				}
			})
		}
	}
}

func TestFirecrackerTemplateRefusesInvalidInputsBeforeRuntimeEffects(t *testing.T) {
	for _, change := range []string{"old-manifest", "config-disk", "manifest-disk", "rootfs-length", "rootfs-hash", "memory-hash", "state-hash", "snapshot-size"} {
		t.Run(change, func(t *testing.T) {
			c, m := fcTemplateFixture(t, 1)
			switch change {
			case "old-manifest":
				m.Schema = ""
			case "config-disk":
				c.DiskSizeMB = 2
			case "manifest-disk":
				m.DiskSizeMB = 2
			case "rootfs-length":
				fcSparseDisk(t, filepath.Join(c.TemplateDir, "rootfs.ext4"), 768)
			case "rootfs-hash":
				m.RootfsSHA256 = digestBytes([]byte("other disk"))
			case "memory-hash":
				m.SnapshotMemSHA256 = digestBytes([]byte("other memory"))
			case "state-hash":
				m.SnapshotStateSHA256 = digestBytes([]byte("other state"))
			case "snapshot-size":
				m.SnapshotMemBytes++
			}
			writeFCTemplateManifest(t, c.TemplateDir, m)
			if _, _, err := loadFCTemplate(c); err == nil {
				t.Fatal("accepted invalid template input")
			}
			if _, err := os.Lstat(c.Home); !os.IsNotExist(err) {
				t.Fatalf("invalid template created runtime home: %v", err)
			}
		})
	}
}

func TestFirecrackerCacheConcurrentPublication(t *testing.T) {
	c, m := fcTemplateFixture(t, 1)
	const count = 8
	paths, errs := make([]string, count), make([]error, count)
	var wg sync.WaitGroup
	for i := range count {
		wg.Add(1)
		go func() { defer wg.Done(); _, paths[i], errs[i] = loadFCTemplate(c) }()
	}
	wg.Wait()
	for i := range count {
		if errs[i] != nil || paths[i] != paths[0] {
			t.Fatalf("concurrent publisher %d: path=%s err=%v", i, paths[i], errs[i])
		}
	}
	if err := validateFCCache(paths[0], m); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(c.Home, "snapshots"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("publication left incomplete directories: %v %v", entries, err)
	}
}

func TestFirecrackerRestoreRefusesDiskMismatchBeforeNativeEffects(t *testing.T) {
	n := openNumeric(t, filepath.Join(t.TempDir(), "resources"), Guaranteed, 8<<30, numericReader())
	home := t.TempDir()
	source := filepath.Join(home, "snapshots", "captured")
	if err := os.MkdirAll(source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "complete"), []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	fcSparseDisk(t, filepath.Join(source, "rootfs.ext4"), 768<<20)
	driver := &fcAbsentDriver{}
	f := &Firecracker{driver: driver, w: &Worker{resources: n, config: Config{Home: home, CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, OperationTimeoutSeconds: 2}}}
	i := core.Instance{ID: "disk-mismatch", StorageMode: "none", AccessToken: strings.Repeat("a", 64), CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24983}}}
	snap := core.Snapshot{ID: "captured", EngineRef: "platform-captured:capture", AccessToken: strings.Repeat("b", 64), StorageMode: "none"}
	_, err := f.Restore(context.Background(), i, core.Storage{}, snap)
	if err == nil || !strings.Contains(err.Error(), "raw device length") || driver.kills != 0 {
		t.Fatalf("disk mismatch reached native path: %v", err)
	}
	if n.Status().CommittedMemoryBytes != 0 {
		t.Fatal("disk mismatch acquired resources")
	}
}
