package fctemplate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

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
