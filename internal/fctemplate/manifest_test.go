package fctemplate

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestValidateArtifactsParallelAndOrdered(t *testing.T) {
	dir := t.TempDir()
	pin := strings.Repeat("a", 64)
	m := Manifest{Schema: Schema, VCPUs: 1, MemMiB: 128, DiskSizeMB: 1, DrivePath: firecracker.JailDisk, FirecrackerSHA256: pin, KernelSHA256: pin, EnvdSHA256: pin}
	for name, data := range map[string][]byte{"rootfs.ext4": make([]byte, MiB), "snapshot.mem": {1}, "snapshot.state": {2}} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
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
