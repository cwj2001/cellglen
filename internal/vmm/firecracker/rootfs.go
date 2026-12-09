package firecracker

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const (
	ext4SuperblockOffset     = 1024
	ext4SuperblockSize       = 1024
	ext4Magic                = 0xEF53
	ext4FeatureIncompat64Bit = 0x0080
	ext4MaxLogBlockSize      = 6
)

// RootfsGeometry captures the native block-device and ext4 superblock ceilings
// enforced by Firecracker (virtio-blk length) and the guest Linux ext4 driver
// (fixed inode table size s_inodes_count and block count * block size).
type RootfsGeometry struct {
	RawBytes        int64
	FilesystemBytes int64
	BlockSize       uint64
	BlocksCount     uint64
	FreeBlocks      uint64
	ReservedBlocks  uint64
	InodesCount     uint64
	FreeInodes      uint64
	InodeSize       uint32
}

// RootfsLimits defines hard per-sandbox private disk byte and guest inode
// ceilings validated directly against the rootfs.ext4 image.
type RootfsLimits struct {
	MaxDiskBytes int64
	MaxInodes    int64
}

// InspectRootfsExt4 validates that path is a nonsymlink regular file containing
// a consistent ext4 superblock whose filesystem fits within the raw device size.
func InspectRootfsExt4(path string) (RootfsGeometry, error) {
	var zero RootfsGeometry
	if !filepath.IsAbs(path) {
		return zero, errors.New("Firecracker rootfs path must be absolute")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return zero, err
	}
	defer f.Close()

	before, err := f.Stat()
	if err != nil {
		return zero, err
	}
	if !before.Mode().IsRegular() || before.Size() < ext4SuperblockOffset+ext4SuperblockSize {
		return zero, errors.New("Firecracker rootfs is not a valid regular ext4 image")
	}

	var sb [ext4SuperblockSize]byte
	n, err := f.ReadAt(sb[:], ext4SuperblockOffset)
	if err != nil && !errors.Is(err, io.EOF) {
		return zero, err
	}
	if n != ext4SuperblockSize {
		return zero, errors.New("Firecracker rootfs superblock is truncated")
	}

	after, err := f.Stat()
	if err != nil {
		return zero, err
	}
	if after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return zero, errors.New("Firecracker rootfs changed during geometry inspection")
	}

	return parseExt4Superblock(sb[:], before.Size())
}

func parseExt4Superblock(sb []byte, rawBytes int64) (RootfsGeometry, error) {
	var zero RootfsGeometry
	if len(sb) != ext4SuperblockSize || rawBytes < ext4SuperblockOffset+ext4SuperblockSize {
		return zero, errors.New("Firecracker rootfs superblock is invalid")
	}
	magic := binary.LittleEndian.Uint16(sb[0x38:0x3a])
	if magic != ext4Magic {
		return zero, fmt.Errorf("Firecracker rootfs is not ext4 (magic=0x%04x)", magic)
	}
	logBlockSize := binary.LittleEndian.Uint32(sb[0x18:0x1c])
	if logBlockSize > ext4MaxLogBlockSize {
		return zero, errors.New("Firecracker rootfs has unsupported ext4 block size")
	}
	blockSize := uint64(1024) << logBlockSize

	firstDataBlock := binary.LittleEndian.Uint32(sb[0x14:0x18])
	if (blockSize == 1024 && firstDataBlock != 1) || (blockSize > 1024 && firstDataBlock != 0) {
		return zero, errors.New("Firecracker rootfs has inconsistent ext4 first data block")
	}

	inodesCount := uint64(binary.LittleEndian.Uint32(sb[0x00:0x04]))
	blocksLo := uint64(binary.LittleEndian.Uint32(sb[0x04:0x08]))
	reservedLo := uint64(binary.LittleEndian.Uint32(sb[0x08:0x0c]))
	freeBlocksLo := uint64(binary.LittleEndian.Uint32(sb[0x0c:0x10]))
	freeInodes := uint64(binary.LittleEndian.Uint32(sb[0x10:0x14]))
	blocksPerGroup := uint64(binary.LittleEndian.Uint32(sb[0x20:0x24]))
	inodesPerGroup := uint64(binary.LittleEndian.Uint32(sb[0x28:0x2c]))
	revLevel := binary.LittleEndian.Uint32(sb[0x4c:0x50])
	featureIncompat := binary.LittleEndian.Uint32(sb[0x60:0x64])

	var inodeSize uint32 = 128
	switch revLevel {
	case 0:
	case 1:
		inodeSize = uint32(binary.LittleEndian.Uint16(sb[0x58:0x5a]))
		if inodeSize < 128 || inodeSize&(inodeSize-1) != 0 || uint64(inodeSize) > blockSize {
			return zero, errors.New("Firecracker rootfs has invalid ext4 inode size")
		}
	default:
		return zero, errors.New("Firecracker rootfs has unsupported ext4 revision")
	}

	blocksCount := blocksLo
	reservedBlocks := reservedLo
	freeBlocks := freeBlocksLo
	if featureIncompat&ext4FeatureIncompat64Bit != 0 {
		blocksHi := uint64(binary.LittleEndian.Uint32(sb[0x150:0x154]))
		reservedHi := uint64(binary.LittleEndian.Uint32(sb[0x154:0x158]))
		freeBlocksHi := uint64(binary.LittleEndian.Uint32(sb[0x158:0x15c]))
		blocksCount |= blocksHi << 32
		reservedBlocks |= reservedHi << 32
		freeBlocks |= freeBlocksHi << 32
	}

	if inodesCount == 0 || blocksCount == 0 || blocksPerGroup == 0 || inodesPerGroup == 0 {
		return zero, errors.New("Firecracker rootfs ext4 geometry has zero blocks or inodes")
	}
	if inodesCount%inodesPerGroup != 0 {
		return zero, errors.New("Firecracker rootfs ext4 inode count does not match group geometry")
	}
	if freeInodes > inodesCount || freeBlocks > blocksCount || reservedBlocks > blocksCount {
		return zero, errors.New("Firecracker rootfs ext4 free/reserved counts exceed totals")
	}
	if blocksCount > uint64(math.MaxInt64)/blockSize {
		return zero, errors.New("Firecracker rootfs ext4 size overflows 64-bit bytes")
	}
	fsBytes := int64(blocksCount * blockSize)
	if fsBytes > rawBytes {
		return zero, errors.New("Firecracker rootfs ext4 filesystem exceeds raw block device length")
	}

	return RootfsGeometry{
		RawBytes:        rawBytes,
		FilesystemBytes: fsBytes,
		BlockSize:       blockSize,
		BlocksCount:     blocksCount,
		FreeBlocks:      freeBlocks,
		ReservedBlocks:  reservedBlocks,
		InodesCount:     inodesCount,
		FreeInodes:      freeInodes,
		InodeSize:       inodeSize,
	}, nil
}

// ValidateRootfsQuota verifies that path is a genuine ext4 rootfs image whose
// raw block-device length and kernel-enforced ext4 inode ceiling obey the
// configured per-sandbox limits.
func ValidateRootfsQuota(path string, expectedRawBytes, maxDiskBytes, maxInodes int64) (RootfsGeometry, error) {
	if expectedRawBytes < 0 || maxDiskBytes < 0 || maxInodes < 0 {
		return RootfsGeometry{}, errors.New("invalid Firecracker rootfs quota bounds")
	}
	geom, err := InspectRootfsExt4(path)
	if err != nil {
		return RootfsGeometry{}, err
	}
	if expectedRawBytes > 0 && geom.RawBytes != expectedRawBytes {
		return RootfsGeometry{}, errors.New("Firecracker rootfs raw device length does not match diskSizeMB")
	}
	if maxDiskBytes > 0 && (geom.RawBytes > maxDiskBytes || geom.FilesystemBytes > maxDiskBytes) {
		return RootfsGeometry{}, fmt.Errorf("Firecracker rootfs size %d exceeds sandbox disk limit %d", geom.RawBytes, maxDiskBytes)
	}
	if maxInodes > 0 && geom.InodesCount > uint64(maxInodes) {
		return RootfsGeometry{}, fmt.Errorf("Firecracker rootfs ext4 inode count %d exceeds sandbox inode limit %d", geom.InodesCount, maxInodes)
	}
	return geom, nil
}
