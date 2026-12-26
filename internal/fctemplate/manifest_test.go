package fctemplate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestMeasureContextParallelAndOrdered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan string, 3)
		release, root := make(chan struct{}), make(chan struct{})
		done := make(chan error, 1)
		go func() {
			_, err := (Manifest{}).measureArtifacts("template", func(path string) (artifactStamp, string, error) {
				name := filepath.Base(path)
				started <- name
				<-release
				if name == "rootfs.ext4" {
					<-root
				}
				return artifactStamp{}, "", errors.New(name)
			})
			done <- err
		}()
		synctest.Wait()
		if len(started) != 3 {
			t.Errorf("only %d artifact reads in flight", len(started))
		}
		close(release)
		synctest.Wait()
		close(root)
		if err := <-done; err == nil || err.Error() != "rootfs.ext4" {
			t.Fatalf("first measurement error = %v, want rootfs.ext4", err)
		}
	})

	dir := t.TempDir()
	if _, err := (Manifest{}).MeasureContext(t.Context(), dir); !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "rootfs.ext4") {
		t.Fatalf("first missing artifact = %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (Manifest{}).MeasureContext(ctx, dir); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled measurement = %v", err)
	}
}

func TestMeasureContextSparseAndDenseFiles(t *testing.T) {
	const size = 2*MiB + 12345
	for _, tc := range []struct {
		name    string
		offsets []int64
	}{
		{"leading hole", []int64{size - 1}},
		{"middle hole", []int64{0, size - 1}},
		{"trailing hole", []int64{0}},
		{"all holes", nil},
		{"dense", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "snapshot.mem")
			f, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := f.Truncate(size); err != nil {
				t.Fatal(err)
			}
			for i, offset := range tc.offsets {
				if _, err := f.WriteAt([]byte{byte(i + 1)}, offset); err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "dense" {
				if _, err := f.Write(bytes.Repeat([]byte{0xab}, int(size))); err != nil {
					t.Fatal(err)
				}
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(data)
			want := hex.EncodeToString(sum[:])
			n, digest, err := measureContext(t.Context(), path)
			if err != nil || n != int64(len(data)) || digest != want {
				t.Fatalf("measured (%d, %s, %v), want (%d, %s)", n, digest, err, len(data), want)
			}
			if got, err := hashFile(t.Context(), path); err != nil || got != want {
				t.Fatalf("asset hash = %s, %v, want %s", got, err, want)
			}
		})
	}
}

func checkSparseCopy(t *testing.T, src string, mode os.FileMode) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), filepath.Base(src))
	stamp, digest, err := copyArtifactSparse(t.Context(), src, dst, mode)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("copy differs from source (got %d bytes, want %d)", len(got), len(want))
	}
	sum := sha256.Sum256(got)
	if stamp.size != int64(len(want)) || digest != hex.EncodeToString(sum[:]) || info.Mode().Perm() != mode {
		t.Fatalf("copy = (%d, %s, %o), want (%d, %x, %o)", stamp.size, digest, info.Mode().Perm(), len(want), sum, mode)
	}
	return dst
}

func TestCopyArtifactSparseTails(t *testing.T) {
	const size = 47<<10 + 13
	for _, tc := range []struct {
		name string
		last int
	}{
		{"nonzero final byte", size - 1},
		{"zero tail", 4095},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := filepath.Join(t.TempDir(), "snapshot.state")
			data := make([]byte, size)
			data[0], data[tc.last] = 1, 2
			if err := os.WriteFile(src, data, 0600); err != nil {
				t.Fatal(err)
			}
			checkSparseCopy(t, src, firecracker.RestoreInputMode)
		})
	}
}

func TestCopyArtifactSparseExistingHoles(t *testing.T) {
	src := filepath.Join(t.TempDir(), "rootfs.ext4")
	f, err := os.Create(src)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(5 * MiB); err != nil {
		t.Fatal(err)
	}
	for _, off := range []int64{MiB + 7, 3*MiB + 11} {
		if _, err := f.WriteAt([]byte("extent"), off); err != nil {
			t.Fatal(err)
		}
	}
	checkSparseCopy(t, src, 0444)
}

func TestCopyArtifactSparseRefusesExistingDestination(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "source"), filepath.Join(dir, "snapshot.mem")
	if err := os.WriteFile(src, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(src, dst); err != nil {
		t.Fatal(err)
	}
	if _, _, err := copyArtifactSparse(t.Context(), src, dst, 0444); !errors.Is(err, os.ErrExist) {
		t.Fatalf("copy over symlink: %v", err)
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "original" {
		t.Fatalf("symlink or target changed: %q, %v", got, err)
	}
}

func TestCopyArtifactSparseCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dir := t.TempDir()
	dst := filepath.Join(dir, "snapshot.mem")
	if _, _, err := copyArtifactSparse(ctx, filepath.Join(dir, "missing"), dst, 0444); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled copy: %v", err)
	}
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled copy left an output: %v", err)
	}
}

func templateArtifacts(t *testing.T) (string, Manifest) {
	t.Helper()
	dir := t.TempDir()
	pin := strings.Repeat("a", 64)
	m := Manifest{Schema: Schema, VCPUs: 1, MemMiB: 128, DiskSizeMB: 1, DrivePath: firecracker.JailDisk, FirecrackerSHA256: pin, KernelSHA256: pin, EnvdSHA256: pin}
	for name, data := range map[string][]byte{"rootfs.ext4": make([]byte, MiB), "snapshot.mem": {1}, "snapshot.state": {2}} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, m
}

func TestMeasureContextRequiresMatchingGeometry(t *testing.T) {
	dir, m := templateArtifacts(t)
	m.DiskSizeMB++
	if _, err := m.MeasureContext(t.Context(), dir); err == nil {
		t.Fatal("measurement accepted a rootfs shorter than the requested disk")
	}
	if _, err := m.copyArtifacts(t.Context(), t.TempDir(), dir, dir); err == nil {
		t.Fatal("copy accepted a rootfs shorter than the requested disk")
	}
}

func TestPublishRejectsReplacedArtifact(t *testing.T) {
	capture, m := templateArtifacts(t)
	dir, vm := t.TempDir(), t.TempDir()
	if err := os.Rename(filepath.Join(capture, "rootfs.ext4"), filepath.Join(vm, "rootfs.ext4")); err != nil {
		t.Fatal(err)
	}
	measured, err := m.copyArtifacts(t.Context(), dir, vm, capture)
	if err != nil {
		t.Fatal(err)
	}
	if err := measured.Manifest.ValidateArtifactsContext(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
	replacement := filepath.Join(dir, "replacement")
	if err := os.WriteFile(replacement, []byte{3}, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, filepath.Join(dir, "snapshot.state")); err != nil {
		t.Fatal(err)
	}
	if err := measured.publish(t.Context(), BuildOptions{Out: dir}); !errors.Is(err, ErrArtifactsChanged) {
		t.Fatalf("publishing replaced snapshot: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "template.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("publication marker should not exist after rejection: %v", err)
	}
}

type cancelAfterPublication struct {
	context.Context
	cancel context.CancelFunc
	marker string
}

func (c cancelAfterPublication) Err() error {
	if _, err := os.Lstat(c.marker); err == nil {
		c.cancel()
	}
	return c.Context.Err()
}

func TestPublishRemovesMarkerWhenRevalidationFails(t *testing.T) {
	dir, m := templateArtifacts(t)
	m, err := m.MeasureContext(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	// Without reusable stamps, both checks must validate the artifacts.
	measured := MeasuredTemplate{Manifest: m}
	marker := filepath.Join(dir, "template.json")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err = measured.publish(cancelAfterPublication{ctx, cancel, marker}, BuildOptions{Out: dir})
	if !errors.Is(err, ErrArtifactsChanged) || !errors.Is(err, context.Canceled) {
		t.Fatalf("publishing with canceled revalidation: %v", err)
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("publication marker should not exist after failed revalidation: %v", err)
	}
}

func TestValidateArtifactsParallelAndOrdered(t *testing.T) {
	dir, m := templateArtifacts(t)
	pin := m.FirecrackerSHA256
	m, err := m.Measure(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.ValidateArtifacts(dir); err != nil {
		t.Fatal(err)
	}
	m.BaseImageSHA256 = pin
	if err := m.ValidateArtifacts(dir); err != nil {
		t.Fatalf("shared base must not be required in the template directory: %v", err)
	}
	m.RootfsSHA256, m.SnapshotMemSHA256, m.SnapshotStateSHA256 = pin, pin, pin
	synctest.Test(t, func(t *testing.T) {
		// Hold all three reads, then let the last two mismatches finish first.
		started := make(chan string, 3)
		release, root := make(chan struct{}), make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- m.validateArtifacts(dir, func(path string) (int64, string, error) {
				started <- filepath.Base(path)
				<-release
				if filepath.Base(path) == "rootfs.ext4" {
					<-root
				}
				return measureContext(context.Background(), path)
			})
		}()
		synctest.Wait()
		if len(started) != 3 {
			t.Errorf("only %d artifact reads in flight", len(started))
		}
		close(release)
		synctest.Wait()
		close(root)
		if err := <-done; err == nil || !strings.Contains(err.Error(), "rootfs.ext4") {
			t.Fatalf("first mismatch = %v, want rootfs.ext4", err)
		}
	})
	if err := m.ValidateArtifacts(dir); err == nil || !strings.Contains(err.Error(), "rootfs.ext4") {
		t.Fatalf("first mismatch = %v, want rootfs.ext4", err)
	}
}

func TestManifestBootstrapIdentityCompatibility(t *testing.T) {
	const pin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const legacy = `{"schema":"firecracker.template/2","vcpus":1,"memMiB":128,"diskSizeMB":1,"drivePath":"/rootfs.ext4",` +
		`"firecrackerSHA256":"` + pin + `","kernelSHA256":"` + pin + `","envdSHA256":"` + pin + `",` +
		`"rootfsSHA256":"` + pin + `","rootfsBytes":1048576,"snapshotMemSHA256":"` + pin + `","snapshotMemBytes":128,` +
		`"snapshotStateSHA256":"` + pin + `","snapshotStateBytes":1}`
	dir := t.TempDir()
	path := filepath.Join(dir, "template.json")
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m.Bootstrap != (BootstrapCapabilities{}) || m.Bootstrap.DirectInit() {
		t.Fatalf("legacy manifest enabled direct init: %+v", m.Bootstrap)
	}
	const legacyArgs = "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/init.sh quiet"
	if m.Init != "" || m.BootArgs() != legacyArgs {
		t.Fatalf("legacy manifest changed boot args: %q", m.BootArgs())
	}
	sum := sha256.Sum256([]byte(legacy))
	id, err := m.Identity()
	if err != nil || id != hex.EncodeToString(sum[:]) {
		t.Fatalf("legacy identity changed: %q, %v", id, err)
	}
	m.Bootstrap = BootstrapCapabilities{
		GuestNetwork: "native-v1", ProcessEnvMode: "explicit-v1", InitReady: "init-ready-v1", EnvdVersion: "0.10.0+cellglen.native1",
	}
	if !m.Bootstrap.DirectInit() {
		t.Fatalf("verified bootstrap not supported: %+v", m.Bootstrap)
	}
	newID, err := m.Identity()
	if err != nil || newID == id {
		t.Fatalf("observed bootstrap isn't bound into identity: %q, %v", newID, err)
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	decoded, err := Read(dir)
	if err != nil || decoded != m || !decoded.Bootstrap.DirectInit() {
		t.Fatalf("new manifest roundtrip: %+v, %v", decoded, err)
	}
	for _, b := range []BootstrapCapabilities{
		{GuestNetwork: "native-v1"},
		{GuestNetwork: "native-v2", ProcessEnvMode: "explicit-v1", InitReady: "init-ready-v1", EnvdVersion: m.Bootstrap.EnvdVersion},
		{GuestNetwork: "native-v1", ProcessEnvMode: "explicit-v1", InitReady: "ready-v1", EnvdVersion: m.Bootstrap.EnvdVersion},
		{GuestNetwork: "native-v1", ProcessEnvMode: "explicit-v1", InitReady: "init-ready-v1", EnvdVersion: "0.10.0, 0.10.0"},
	} {
		if b.DirectInit() {
			t.Errorf("incomplete or unsupported bootstrap enabled direct init: %+v", b)
		}
	}
}

func TestManifestOCIInitRoundTrip(t *testing.T) {
	const initPath = "/.cellglen-envd"
	const args = "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/.cellglen-envd quiet"
	dir, m := templateArtifacts(t)
	m, err := m.Measure(dir)
	if err != nil {
		t.Fatal(err)
	}
	legacyID, err := m.Identity()
	if err != nil {
		t.Fatal(err)
	}
	m.Init = initPath
	encoded, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(encoded, []byte(`"init":"/.cellglen-envd"`)) {
		t.Fatalf("manifest didn't publish init: %s", encoded)
	}
	path := filepath.Join(dir, "template.json")
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	read, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	if read.Init != initPath || read.BootArgs() != args {
		t.Fatalf("manifest lost OCI init: init=%q boot args=%q", read.Init, read.BootArgs())
	}
	if got, err := read.Identity(); err != nil || got == legacyID {
		t.Fatalf("OCI init not bound to template identity: %q, %v", got, err)
	}
	for _, invalid := range []string{"/init.sh", "/bin/sh", ".cellglen-envd", "/.cellglen-envd init=/bin/sh"} {
		read.Init = invalid
		if err := read.Validate(); err == nil {
			t.Errorf("validated unsupported init %q", invalid)
		}
	}
}

func TestManifestCanonicalIdentityAndStrictGeometry(t *testing.T) {
	pin := strings.Repeat("a", 64)
	m := Manifest{Schema: Schema, VCPUs: 1, MemMiB: 512, DiskSizeMB: 1024, DrivePath: firecracker.JailDisk, FirecrackerSHA256: pin, KernelSHA256: pin, EnvdSHA256: pin, RootfsSHA256: pin, RootfsBytes: 1024 * MiB, SnapshotMemSHA256: pin, SnapshotMemBytes: 512 * MiB, SnapshotStateSHA256: pin, SnapshotStateBytes: 4096}
	identity, err := m.Identity()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.MarshalIndent(m, "", "    ")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "baseImageSHA256") {
		t.Fatal("single-disk manifest serialized a base image digest")
	}
	withBase := m
	withBase.BaseImageSHA256 = pin
	if got, err := withBase.Identity(); err != nil || got == identity {
		t.Fatalf("shared base did not produce a distinct valid identity: %s, %v", got, err)
	}
	// Metadata order/whitespace are not identity: decode a differently ordered
	// object with an optional historical annotation before hashing the typed value.
	encoded = append([]byte(`{"image":"alpine:3.23",`), encoded[1:]...)
	dir := t.TempDir()
	if err = os.WriteFile(filepath.Join(dir, "template.json"), encoded, 0600); err != nil {
		t.Fatal(err)
	}
	decoded, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decoded.Identity()
	if err != nil || got != identity {
		t.Fatalf("JSON formatting changed canonical identity: %s %s %v", identity, got, err)
	}
	for _, change := range []struct {
		name string
		edit func(*Manifest)
	}{
		{"legacy", func(m *Manifest) { m.Schema = "" }},
		{"missing-memory-pin", func(m *Manifest) { m.SnapshotMemSHA256 = "" }},
		{"missing-state-length", func(m *Manifest) { m.SnapshotStateBytes = 0 }},
		{"capacity-not-device-size", func(m *Manifest) { m.RootfsBytes = 768 * MiB }},
		{"uppercase-pin", func(m *Manifest) { m.KernelSHA256 = strings.Repeat("A", 64) }},
		{"short-base-pin", func(m *Manifest) { m.BaseImageSHA256 = pin[:63] }},
		{"long-base-pin", func(m *Manifest) { m.BaseImageSHA256 = pin + "a" }},
		{"uppercase-base-pin", func(m *Manifest) { m.BaseImageSHA256 = strings.ToUpper(pin) }},
		{"non-hex-base-pin", func(m *Manifest) { m.BaseImageSHA256 = "g" + pin[1:] }},
		{"overflow", func(m *Manifest) { m.DiskSizeMB = int(^uint(0) >> 1) }},
	} {
		t.Run(change.name, func(t *testing.T) {
			invalid := m
			change.edit(&invalid)
			if _, err := invalid.Identity(); err == nil {
				t.Fatal("invalid manifest acquired a cache identity")
			}
		})
	}
}
