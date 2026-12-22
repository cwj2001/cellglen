package fctemplate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func requireV3(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestManifestV2WireIdentity(t *testing.T) {
	// Historical typed JSON, not an encoding produced by the current Manifest.
	wire := fmt.Sprintf(`{"schema":"firecracker.template/2","vcpus":1,"memMiB":128,"diskSizeMB":1,"drivePath":"/rootfs.ext4","volumeSlots":1,"vsock":true,"firecrackerSHA256":"%[1]s","kernelSHA256":"%[1]s","envdSHA256":"%[1]s","rootfsSHA256":"%[1]s","rootfsBytes":1048576,"baseImageSHA256":"%[1]s","snapshotMemSHA256":"%[1]s","snapshotMemBytes":134217728,"snapshotStateSHA256":"%[1]s","snapshotStateBytes":10,"lifecycleHooks":{}}`, strings.Repeat("a", 64))
	var m Manifest
	requireV3(t, json.Unmarshal([]byte(wire), &m))
	id, err := m.Identity()
	requireV3(t, err)
	want := sha256.Sum256([]byte(wire))
	if id != hex.EncodeToString(want[:]) {
		t.Fatalf("v2 identity drifted: %s, want %x", id, want)
	}
	m.ChunkSize = ChunkSizeV3
	if _, err := m.Identity(); err == nil {
		t.Fatal("mixed v2/v3 integrity evidence acquired an identity")
	}
}

func TestManifestV3CanonicalTree(t *testing.T) {
	dir, m := templateArtifacts(t)
	m.Schema = SchemaV3
	// Nonempty final stripe, with one short data page preceded by a hole.
	mem := filepath.Join(dir, "snapshot.mem")
	f, err := os.Create(mem)
	requireV3(t, err)
	const size = 4<<20 + 4096 + 3
	_, err = f.WriteAt([]byte("abc"), size-3)
	requireV3(t, errors.Join(err, f.Close()))
	m, err = m.Measure(dir)
	requireV3(t, err)
	// Independently construct the two levels of the wire-format commitment.
	var stripe, root bytes.Buffer
	stripe.WriteString("firecracker.template/3\x00stripe\x00")
	requireV3(t, binary.Write(&stripe, binary.BigEndian, [2]uint64{4096, 3}))
	page := sha256.Sum256([]byte("abc"))
	stripe.Write(page[:])
	stripeHash := sha256.Sum256(stripe.Bytes())
	root.WriteString("firecracker.template/3\x00")
	requireV3(t, binary.Write(&root, binary.BigEndian, [2]uint64{size, 4 << 20}))
	start := root.Len()
	requireV3(t, binary.Write(&root, binary.BigEndian, [2]uint64{4 << 20, 4099}))
	root.Write(stripeHash[:])
	want := sha256.Sum256(root.Bytes())
	record := root.Bytes()[start:]
	if m.SnapshotMemSHA256 != hex.EncodeToString(want[:]) || m.SnapshotMemChunks != base64.StdEncoding.EncodeToString(record) {
		t.Fatalf("wrong sparse root or stripe: %s %s", m.SnapshotMemSHA256, m.SnapshotMemChunks)
	}
	id, err := m.Identity()
	requireV3(t, err)
	for name, edit := range map[string]func(*Manifest){
		"chunk size":           func(m *Manifest) { m.ChunkSize *= 2 },
		"logical length":       func(m *Manifest) { m.SnapshotMemBytes++ },
		"all-zero file length": func(m *Manifest) { m.RootfsBytes *= 2; m.DiskSizeMB *= 2 },
		"missing stripe":       func(m *Manifest) { m.SnapshotMemChunks = "" },
		"changed root":         func(m *Manifest) { m.SnapshotMemSHA256 = m.KernelSHA256 },
		"short record":         func(m *Manifest) { m.SnapshotMemChunks = m.SnapshotMemChunks[1:] },
		"malformed base64":     func(m *Manifest) { m.SnapshotMemChunks = "!" + m.SnapshotMemChunks[1:] },
	} {
		t.Run(name, func(t *testing.T) {
			bad := m
			edit(&bad)
			if _, err := bad.Identity(); err == nil {
				t.Fatal("invalid manifest acquired an identity")
			}
		})
	}
	// Malformed positions must fail even when the attacker recomputes the root.
	for name, bounds := range map[string][][2]uint64{
		"unaligned": {{1, 4 << 20}}, "short interior": {{0, 4096}}, "past EOF": {{8 << 20, 1}},
		"overlong tail": {{4 << 20, 4100}}, "overflow": {{1 << 63, 4099}},
		"duplicate": {{4 << 20, 4099}, {4 << 20, 4099}}, "unordered": {{4 << 20, 4099}, {0, 4 << 20}},
	} {
		t.Run(name, func(t *testing.T) {
			var table bytes.Buffer
			for _, b := range bounds {
				requireV3(t, binary.Write(&table, binary.BigEndian, b))
				table.Write(stripeHash[:])
			}
			bad := m
			bad.SnapshotMemChunks = base64.StdEncoding.EncodeToString(table.Bytes())
			sum := sha256.Sum256(append(bytes.Clone(root.Bytes()[:start]), table.Bytes()...))
			bad.SnapshotMemSHA256 = hex.EncodeToString(sum[:])
			if err := bad.Validate(); err == nil {
				t.Fatal("accepted noncanonical record bounds")
			}
		})
	}
	requireV3(t, os.Truncate(mem, size+4096))
	if err := m.ValidateArtifacts(dir); !errors.Is(err, errMismatchV3) {
		t.Fatalf("accepted changed length: %v", err)
	}
	changed, err := m.Measure(dir)
	requireV3(t, err)
	changedID, err := changed.Identity()
	requireV3(t, err)
	if changedID == id || changed.SnapshotMemSHA256 == m.SnapshotMemSHA256 {
		t.Fatal("new trailing zero range was not committed")
	}
}

func TestManifestV3DenseTableBound(t *testing.T) {
	dir, meta := templateArtifacts(t)
	meta.Schema, meta.MemMiB = SchemaV3, 16384
	// Occupy all 4096 stripes without allocating a dense 16 GiB test file.
	f, err := os.Create(filepath.Join(dir, "snapshot.mem"))
	requireV3(t, err)
	const size = 16 << 30
	requireV3(t, f.Truncate(size))
	for off := int64(0); off < size; off += ChunkSizeV3 {
		_, err := f.WriteAt([]byte{1}, off)
		requireV3(t, err)
	}
	requireV3(t, f.Close())
	m, err := meta.Measure(dir)
	requireV3(t, err)
	b, err := json.MarshalIndent(m, "", "  ")
	requireV3(t, err)
	if len(m.SnapshotMemChunks) != 4096*64 || len(b) > MaxManifestBytes {
		t.Fatalf("dense table=%d, JSON=%d", len(m.SnapshotMemChunks), len(b))
	}
	path := filepath.Join(dir, "template.json")
	requireV3(t, os.WriteFile(path, b, 0600))
	got, err := Read(dir)
	requireV3(t, err)
	if got != m {
		t.Fatal("dense manifest did not round-trip")
	}
	requireV3(t, got.ValidateArtifacts(dir))
	legacyDir, legacy := templateArtifacts(t)
	legacy, err = legacy.Measure(legacyDir)
	requireV3(t, err)
	for _, m := range []Manifest{legacy, got} {
		b, err := json.Marshal(m)
		requireV3(t, err)
		b = append(b, bytes.Repeat([]byte(" "), int(m.ManifestLimit())+1-len(b))...)
		requireV3(t, os.WriteFile(path, b, 0600))
		if _, err := Read(dir); err == nil {
			t.Fatalf("read oversized %s manifest", m.Schema)
		}
	}
}

func TestV3ValidationRefusesReplacements(t *testing.T) {
	dir, m := templateArtifacts(t)
	m.Schema = SchemaV3
	measured, err := m.MeasureForBuild(t.Context(), dir)
	requireV3(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := measured.Manifest.ValidateArtifactsContext(ctx, dir); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %v", err)
	}
	state := filepath.Join(dir, "snapshot.state")
	requireV3(t, os.Rename(state, state+".original"))
	requireV3(t, os.Symlink(state+".original", state))
	if err := measured.publish(t.Context(), BuildOptions{Out: dir}); !errors.Is(err, ErrArtifactsChanged) {
		t.Fatalf("published replacement symlink: %v", err)
	}
}

func benchmarkValidateSparse(b *testing.B, schema string, gib, dataMiB int) {
	dir := b.TempDir()
	pin := strings.Repeat("a", 64)
	meta := Manifest{Schema: schema, VCPUs: 8, MemMiB: gib << 10, DiskSizeMB: 1, DrivePath: firecracker.JailDisk, FirecrackerSHA256: pin, KernelSHA256: pin, EnvdSHA256: pin}
	requireV3(b, os.WriteFile(filepath.Join(dir, "rootfs.ext4"), make([]byte, MiB), 0600))
	requireV3(b, os.WriteFile(filepath.Join(dir, "snapshot.state"), []byte("state"), 0600))
	f, err := os.Create(filepath.Join(dir, "snapshot.mem"))
	requireV3(b, err)
	size := int64(gib) << 30
	requireV3(b, f.Truncate(size))
	data := bytes.Repeat([]byte{0xab}, int(MiB))
	// Distribute full 4 MiB runs across the image, including leading/trailing holes.
	for i := range dataMiB {
		off := (int64(i/4+1)*(size/ChunkSizeV3)/int64(dataMiB/4+1))*ChunkSizeV3 + int64(i%4)*MiB
		_, err := f.WriteAt(data, off)
		requireV3(b, err)
	}
	requireV3(b, f.Close())
	m, err := meta.Measure(dir)
	requireV3(b, err)
	b.SetBytes(size)
	b.ReportAllocs()
	ctx := b.Context()
	for b.Loop() {
		if err := m.ValidateArtifactsContext(ctx, dir); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkValidateV2Sparse1GiB(b *testing.B)  { benchmarkValidateSparse(b, Schema, 1, 20) }
func BenchmarkValidateV3Sparse1GiB(b *testing.B)  { benchmarkValidateSparse(b, SchemaV3, 1, 20) }
func BenchmarkValidateV3Sparse16GiB(b *testing.B) { benchmarkValidateSparse(b, SchemaV3, 16, 300) }
