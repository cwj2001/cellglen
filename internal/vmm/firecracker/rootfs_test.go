package firecracker

import (
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func makeRealExt4Image(t *testing.T, path string, sizeBytes int64, inodes string) {
	t.Helper()
	mkfs, err := exec.LookPath("mkfs.ext4")
	if err != nil {
		for _, candidate := range []string{"/usr/sbin/mkfs.ext4", "/sbin/mkfs.ext4"} {
			if _, statErr := os.Stat(candidate); statErr == nil {
				mkfs = candidate
				break
			}
		}
	}
	if mkfs == "" {
		t.Skip("mkfs.ext4 not available in PATH or /usr/sbin")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(sizeBytes); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	args := []string{"-q", "-F"}
	if inodes != "" {
		args = append(args, "-N", inodes)
	}
	args = append(args, path)
	if out, err := exec.Command(mkfs, args...).CombinedOutput(); err != nil {
		t.Fatalf("mkfs.ext4 failed: %v: %s", err, out)
	}
}

func writeSyntheticExt4(t *testing.T, path string, rawBytes int64, blocks, inodes, blocksPerGroup, inodesPerGroup uint32, logBlockSize uint32) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = f.Truncate(rawBytes); err != nil {
		t.Fatal(err)
	}
	var sb [ext4SuperblockSize]byte
	binary.LittleEndian.PutUint32(sb[0x00:0x04], inodes)
	binary.LittleEndian.PutUint32(sb[0x04:0x08], blocks)
	binary.LittleEndian.PutUint32(sb[0x0c:0x10], blocks/2)
	binary.LittleEndian.PutUint32(sb[0x10:0x14], inodes/2)
	if logBlockSize == 0 {
		binary.LittleEndian.PutUint32(sb[0x14:0x18], 1)
	}
	binary.LittleEndian.PutUint32(sb[0x18:0x1c], logBlockSize)
	binary.LittleEndian.PutUint32(sb[0x20:0x24], blocksPerGroup)
	binary.LittleEndian.PutUint32(sb[0x28:0x2c], inodesPerGroup)
	binary.LittleEndian.PutUint16(sb[0x38:0x3a], ext4Magic)
	binary.LittleEndian.PutUint32(sb[0x4c:0x50], 1)
	binary.LittleEndian.PutUint16(sb[0x58:0x5a], 256)
	if _, err = f.WriteAt(sb[:], ext4SuperblockOffset); err != nil {
		t.Fatal(err)
	}
}

func TestInspectRootfsExt4MatchesRealMkfsExt4(t *testing.T) {
	dir := t.TempDir()
	img := filepath.Join(dir, "rootfs.ext4")
	const rawBytes = 16 << 20
	makeRealExt4Image(t, img, rawBytes, "2048")

	geom, err := InspectRootfsExt4(img)
	if err != nil {
		t.Fatalf("InspectRootfsExt4 failed on real ext4 image: %v", err)
	}
	if geom.RawBytes != rawBytes || geom.FilesystemBytes != rawBytes {
		t.Fatalf("unexpected byte geometry: %+v", geom)
	}
	if geom.InodesCount != 2048 {
		t.Fatalf("inodes=%d want 2048 (geom=%+v)", geom.InodesCount, geom)
	}
	if geom.BlockSize != 1024 && geom.BlockSize != 4096 {
		t.Fatalf("unexpected block size %d", geom.BlockSize)
	}
	if geom.FreeInodes == 0 || geom.FreeInodes >= geom.InodesCount {
		t.Fatalf("unexpected free inodes %d (total=%d)", geom.FreeInodes, geom.InodesCount)
	}

	if _, err = ValidateRootfsQuota(img, rawBytes, rawBytes, 2048); err != nil {
		t.Fatalf("exact quota match rejected: %v", err)
	}
	if _, err = ValidateRootfsQuota(img, rawBytes, rawBytes-1, 2048); err == nil || !strings.Contains(err.Error(), "disk limit") {
		t.Fatalf("oversized disk accepted: %v", err)
	}
	if _, err = ValidateRootfsQuota(img, rawBytes, rawBytes, 2047); err == nil || !strings.Contains(err.Error(), "inode limit") {
		t.Fatalf("over-limit inodes accepted: %v", err)
	}
	if _, err = ValidateRootfsQuota(img, rawBytes+(1<<20), rawBytes+(1<<20), 4096); err == nil || !strings.Contains(err.Error(), "raw device length") {
		t.Fatalf("raw device length mismatch accepted: %v", err)
	}
}

func TestInspectRootfsExt4RejectsCorruptSymlinkAndOversizedSuperblock(t *testing.T) {
	dir := t.TempDir()

	// All-zero sparse file (no ext4 magic) must fail closed.
	zeroImg := filepath.Join(dir, "zero.ext4")
	f, err := os.Create(zeroImg)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(4 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err = InspectRootfsExt4(zeroImg); err == nil || !strings.Contains(err.Error(), "not ext4") {
		t.Fatalf("zero sparse file accepted as ext4: %v", err)
	}

	// Valid synthetic ext4 passes.
	validImg := filepath.Join(dir, "valid.ext4")
	writeSyntheticExt4(t, validImg, 4<<20, 1024, 1024, 1024, 1024, 2) // 4096B blocks * 1024 = 4 MiB
	geom, err := InspectRootfsExt4(validImg)
	if err != nil || geom.FilesystemBytes != 4<<20 || geom.InodesCount != 1024 {
		t.Fatalf("valid synthetic ext4 rejected: geom=%+v err=%v", geom, err)
	}

	// Symlink to valid ext4 must be refused (O_NOFOLLOW).
	link := filepath.Join(dir, "link.ext4")
	if err = os.Symlink(validImg, link); err != nil {
		t.Fatal(err)
	}
	if _, err = InspectRootfsExt4(link); err == nil {
		t.Fatal("symlink rootfs accepted")
	}

	// Filesystem claiming more bytes than raw backing device must fail.
	exceedImg := filepath.Join(dir, "exceed.ext4")
	writeSyntheticExt4(t, exceedImg, 4<<20, 2048, 1024, 1024, 1024, 2) // claims 8 MiB on 4 MiB file
	if _, err = InspectRootfsExt4(exceedImg); err == nil || !strings.Contains(err.Error(), "exceeds raw block device") {
		t.Fatalf("oversized ext4 superblock accepted: %v", err)
	}

	// Relative path refused.
	if _, err = InspectRootfsExt4("relative.ext4"); err == nil {
		t.Fatal("relative rootfs path accepted")
	}
}

func TestDriverStartEnforcesRootfsLimitsBeforeCreatingVMDir(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "home")
	img := filepath.Join(dir, "rootfs.ext4")
	writeSyntheticExt4(t, img, 4<<20, 1024, 4096, 1024, 1024, 2)

	d := &Driver{
		Root:       root,
		Helper:     filepath.Join(dir, "missing-helper"),
		DiskLimits: RootfsLimits{MaxDiskBytes: 4 << 20, MaxInodes: 2048},
	}
	_, err := d.Boot(context.Background(), "vm1", Machine{VCPUs: 1, MemoryMiB: 64}, img, Network{Namespace: "cgvm-1", TapName: "tap1", GuestMAC: "02:00:00:00:00:01"}, Placement{}, "")
	if err == nil || !strings.Contains(err.Error(), "inode limit") {
		t.Fatalf("driver did not reject over-inode rootfs before VM dir creation: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, "vms", "vm1")); !os.IsNotExist(statErr) {
		t.Fatalf("rejected start created VM directory: %v", statErr)
	}
}
