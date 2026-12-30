package checkpointstore

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/sys/unix"
)

const archiveDescriptorName = "descriptor.json"

// CoalesceOptions controls the bounds, member order, and permissions of a
// coalesced archive. MemberLimits further caps named members in both archives;
// ExpectedSizes constrains the diff for coalescing or the full archive for
// unpacking. A zero MaxMemberBytes uses 1 TiB,
// a zero FileMode uses 0600, and any written descriptor has mode 0600.
// OutputMember limits which member is written; the other members are still validated.
type CoalesceOptions struct {
	MaxMemberBytes  int64
	ExpectedMembers []string
	MemberLimits    map[string]int64
	ExpectedSizes   map[string]int64
	FileMode        os.FileMode
	WriteDescriptor bool
	OutputMember    string
}

// CoalesceArchivesToDir unpacks a full base and applies a diff in an existing
// destination directory. It does not overwrite caller files or close readers.
func CoalesceArchivesToDir(ctx context.Context, base, diff ArchiveReader, destDir string, opts CoalesceOptions) ([]byte, error) {
	if base == nil || diff == nil {
		return nil, archiveReadError("base or diff archive missing", nil)
	}
	return coalesceArchives(ctx, base, nil, diff, destDir, opts)
}

// UnpackFullArchiveToDir validates and unpacks a full archive in destDir.
func UnpackFullArchiveToDir(ctx context.Context, archive ArchiveReader, destDir string, opts CoalesceOptions) ([]byte, error) {
	if archive == nil {
		return nil, archiveReadError("full archive missing", nil)
	}
	return coalesceArchives(ctx, archive, nil, nil, destDir, opts)
}

// CoalesceFromBaseDir creates members in an existing destination directory,
// cloning overlay members from baseDir and leaving the base untouched.
func CoalesceFromBaseDir(ctx context.Context, baseDir string, diff ArchiveReader, destDir string, opts CoalesceOptions) ([]byte, error) {
	if diff == nil {
		return nil, archiveReadError("diff archive missing", nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	base, err := openArchiveDir(baseDir)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	return coalesceArchives(ctx, nil, base, diff, destDir, opts)
}

func openArchiveDir(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
}

func openArchiveMemberAt(dir *os.File, name string) (*os.File, int64, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	return regularArchiveSource(os.NewFile(uintptr(fd), name))
}

type coalesceOutput struct {
	*os.File
	size int64
	mode os.FileMode
}

func coalesceArchives(ctx context.Context, base ArchiveReader, baseDir *os.File, diff ArchiveReader, destDir string, opts CoalesceOptions) (_ []byte, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.MaxMemberBytes < 0 || len(opts.ExpectedMembers) > archiveMaxMembers {
		return nil, fmt.Errorf("%w: invalid coalescing bounds", ErrInvalid)
	}
	if opts.MaxMemberBytes == 0 {
		opts.MaxMemberBytes = archiveMaxCloneSize
	}
	if opts.FileMode == 0 {
		opts.FileMode = 0600
	}
	dest, err := openArchiveDir(destDir)
	if err != nil {
		return nil, err
	}
	defer dest.Close()
	outputs := make(map[string]coalesceOutput)
	defer func() {
		for name, out := range outputs {
			if err != nil {
				if cleanupErr := unlinkHeld(dest, name, out.File, 0); cleanupErr != nil {
					err = errors.Join(err, cleanupErr)
				}
			}
			out.Close()
		}
	}()
	create := func(name string, size int64, mode os.FileMode) (*os.File, error) {
		fd, err := unix.Openat(int(dest.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if err != nil {
			return nil, err
		}
		out := os.NewFile(uintptr(fd), name)
		outputs[name] = coalesceOutput{out, size, mode}
		return out, nil
	}
	buffer := make([]byte, 128<<10)
	var descriptor []byte
	var skippedBaseSizes map[string]int64
	if base != nil {
		var order []string
		baseOpts := opts
		if diff != nil {
			baseOpts.ExpectedSizes = nil
			if opts.OutputMember != "" {
				skippedBaseSizes = make(map[string]int64, len(opts.ExpectedMembers))
			}
		}
		descriptor, err = readArchiveMembers(ctx, base, ArchiveMagicFull, baseOpts, buffer, nil, func(name string, size int64, _ uint8) (*os.File, error) {
			if diff != nil {
				order = append(order, name)
			}
			if opts.OutputMember != "" && name != opts.OutputMember {
				if skippedBaseSizes != nil {
					skippedBaseSizes[name] = size
				}
				return nil, nil
			}
			out, err := create(name, size, opts.FileMode)
			if err != nil {
				return nil, err
			}
			return out, out.Truncate(size)
		})
		if err != nil {
			return nil, err
		}
		opts.ExpectedMembers = order
	}
	if diff != nil {
		descriptor, err = readArchiveMembers(ctx, diff, ArchiveMagicDiff, opts, buffer, nil, func(name string, size int64, mode uint8) (*os.File, error) {
			skip := opts.OutputMember != "" && name != opts.OutputMember
			if base != nil {
				if skip {
					if mode == ArchiveMemberModeOverlay && skippedBaseSizes[name] != size {
						return nil, archiveReadError("overlay member size differs from base", nil)
					}
					return nil, nil
				}
				out := outputs[name] // the diff must have exactly the base member order
				if mode == ArchiveMemberModeOverlay {
					if out.size != size {
						return nil, archiveReadError("overlay member size differs from base", nil)
					}
					return out.File, nil
				}
				if err := out.Truncate(0); err != nil {
					return nil, err
				}
				return out.File, out.Truncate(size)
			}
			if skip {
				return nil, nil
			}
			if mode == ArchiveMemberModeReplace {
				out, err := create(name, size, opts.FileMode)
				if err != nil {
					return nil, err
				}
				return out, out.Truncate(size)
			}
			src, srcSize, err := openArchiveMemberAt(baseDir, name)
			if err != nil {
				return nil, err
			}
			defer src.Close()
			if srcSize != size {
				return nil, archiveReadError("overlay member size differs from base", nil)
			}
			out, err := create(name, size, opts.FileMode)
			if err != nil {
				return nil, err
			}
			return out, CloneFileCoW(ctx, src, out, size)
		})
		if err != nil {
			return nil, err
		}
	}
	if _, ok := outputs[opts.OutputMember]; opts.OutputMember != "" && !ok {
		return nil, archiveReadError("requested archive member missing", nil)
	}
	if opts.WriteDescriptor {
		out, err := create(archiveDescriptorName, int64(len(descriptor)), 0600)
		if err != nil {
			return nil, err
		}
		if _, err = out.Write(descriptor); err != nil {
			return nil, err
		}
	}
	for _, out := range outputs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := out.Chmod(out.mode.Perm()); err != nil {
			return nil, err
		}
		if err := out.Sync(); err != nil {
			return nil, err
		}
	}
	if err := dest.Sync(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return descriptor, nil
}

// SplitRangeArchive decodes a Firecracker archive once. The memory file is
// already sparse and sized by the caller; seed it only for an overlay. Either
// output may be omitted when only one part of a full base is needed.
func SplitRangeArchive(ctx context.Context, src ArchiveReader, magic string, memBytes int64, meta io.Writer, mem *os.File, seedMemory func() error) error {
	opts := CoalesceOptions{
		MaxMemberBytes:  archiveMaxCloneSize,
		ExpectedMembers: []string{"rootfs.ext4", "snapshot.mem", "snapshot.state"},
		ExpectedSizes:   map[string]int64{"snapshot.mem": memBytes},
		OutputMember:    "snapshot.mem",
	}
	_, err := readArchiveMembers(ctx, src, magic, opts, make([]byte, 128<<10), meta, func(name string, _ int64, mode uint8) (*os.File, error) {
		if name != opts.OutputMember || mem == nil {
			return nil, nil
		}
		if mode == ArchiveMemberModeOverlay {
			if seedMemory == nil {
				return nil, ErrInvalid
			}
			return mem, seedMemory()
		}
		return mem, nil
	})
	return err
}

// When remainder is set, stream every member other than OutputMember into
// another sparse archive without splitting extents at decoder buffer boundaries.
func readArchiveMembers(ctx context.Context, file ArchiveReader, expectedMagic string, opts CoalesceOptions, buffer []byte, remainder io.Writer, member func(string, int64, uint8) (*os.File, error)) ([]byte, error) {
	magic, descriptor, offset, err := ReadArchiveEnvelope(ctx, file)
	if err != nil {
		return nil, err
	}
	if magic != expectedMagic {
		return nil, archiveReadError("unexpected archive format", nil)
	}
	isDiff := magic == ArchiveMagicDiff
	frame := &SingleZstdFrameReader{Source: contextReader{ctx, io.NewSectionReader(file, offset, file.Size()-offset)}}
	decoder, err := zstd.NewReader(frame, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64<<20), zstd.WithDecoderMaxWindow(64<<20))
	if err != nil {
		return nil, archiveReadError("zstd decoder", err)
	}
	defer decoder.Close()
	r := bufio.NewReaderSize(decoder, 64<<10)
	count, err := readArchiveUint64(r)
	if err != nil || count < 1 || count > archiveMaxMembers || len(opts.ExpectedMembers) != 0 && count != uint64(len(opts.ExpectedMembers)) {
		return nil, archiveReadError("invalid archive member count", err)
	}
	var writer *DiffArchiveWriter
	if remainder != nil {
		writer, err = NewArchiveWriterWithWorkers(remainder, descriptor, int(count)-1, magic, 1)
		if err != nil {
			return nil, err
		}
		defer writer.Close()
	}
	seen := make(map[string]struct{}, count)
	for i := uint64(0); i < count; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		nameLen, err := readArchiveUint64(r)
		if err != nil || nameLen < 1 || nameLen > archiveMaxName {
			return nil, archiveReadError("invalid archive member name length", err)
		}
		var rawName [archiveMaxName]byte
		if _, err = io.ReadFull(r, rawName[:nameLen]); err != nil {
			return nil, archiveReadError("archive member name", err)
		}
		name := string(rawName[:nameLen])
		if !validArchiveName(name) || len(opts.ExpectedMembers) != 0 && opts.ExpectedMembers[i] != name {
			return nil, archiveReadError("invalid archive member name or order", nil)
		}
		if _, ok := seen[name]; ok {
			return nil, archiveReadError("duplicate archive member", nil)
		}
		seen[name] = struct{}{}
		limit := opts.MaxMemberBytes
		if n, ok := opts.MemberLimits[name]; ok {
			limit = min(limit, n)
		}
		size, err := readArchiveUint64(r)
		if err != nil || limit < 1 || size < 1 || size > uint64(limit) {
			return nil, archiveReadError("invalid archive member size", err)
		}
		if exact, ok := opts.ExpectedSizes[name]; ok && int64(size) != exact {
			return nil, archiveReadError("unexpected archive member size", nil)
		}
		mode := ArchiveMemberModeReplace
		if isDiff {
			mode, err = r.ReadByte()
			if err != nil || mode > ArchiveMemberModeOverlay {
				return nil, archiveReadError("invalid diff member mode", err)
			}
		}
		var out *os.File
		var copyTo *DiffArchiveWriter
		if writer != nil && name != opts.OutputMember {
			copyTo = writer
			err = copyTo.BeginMember(name, int64(size), mode)
		} else {
			out, err = member(name, int64(size), mode)
		}
		if err == nil {
			err = readArchiveExtents(ctx, r, out, size, buffer, copyTo)
		}
		if err == nil && copyTo != nil {
			err = copyTo.EndMember()
		}
		if err != nil {
			return nil, fmt.Errorf("archive member %q: %w", name, err)
		}
	}
	end, err := readArchiveUint64(r)
	if err != nil || end != ArchiveEnd {
		return nil, archiveReadError("archive end missing", err)
	}
	if _, err = r.ReadByte(); err != io.EOF || !frame.Done() {
		return nil, archiveReadError("archive trailing data or incomplete compressed frame", err)
	}
	if writer != nil {
		if err := writer.Close(); err != nil {
			return nil, err
		}
	}
	return descriptor, ctx.Err()
}

func readArchiveUint64(r io.Reader) (uint64, error) {
	var b [8]byte
	_, err := io.ReadFull(r, b[:])
	return binary.LittleEndian.Uint64(b[:]), err
}

func readArchiveExtents(ctx context.Context, r io.Reader, out *os.File, size uint64, buffer []byte, copyTo *DiffArchiveWriter) error {
	var previousEnd uint64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var record [16]byte
		if _, err := io.ReadFull(r, record[:]); err != nil {
			return archiveReadError("archive extent header", err)
		}
		offset, length := binary.LittleEndian.Uint64(record[:8]), binary.LittleEndian.Uint64(record[8:])
		if offset == ExtentEnd && length == 0 {
			return nil
		}
		if !validArchiveExtent(offset, length, previousEnd, size) {
			return archiveReadError("invalid archive extent", nil)
		}
		previousEnd = offset + length
		if copyTo != nil {
			if err := copyTo.WriteExtentFrom(int64(offset), int64(length), r); err != nil {
				if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
					return archiveReadError("archive extent payload", err)
				}
				return err
			}
			continue
		}
		for length > 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
			n := min(uint64(len(buffer)), length)
			if _, err := io.ReadFull(r, buffer[:n]); err != nil {
				return archiveReadError("archive extent payload", err)
			}
			if out != nil {
				if _, err := out.WriteAt(buffer[:n], int64(offset)); err != nil {
					return err
				}
			}
			length -= n
			offset += n
		}
	}
}
