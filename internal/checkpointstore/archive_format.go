package checkpointstore

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/klauspost/compress/zstd"
)

const (
	ArchiveMagicFull = "FCSPRS2\n"
	ArchiveMagicDiff = "FCSDF2\n\x00"
	ArchiveEnd       = uint64(0x32444e4543465350)
	ExtentEnd        = ^uint64(0)
	SparsePageSize   = 4096

	ArchiveMemberModeReplace uint8 = 0
	ArchiveMemberModeOverlay uint8 = 1

	archiveEnvelopeBytes = 16
	archiveMaxDescriptor = 1 << 16
	archiveMaxMembers    = 16
	archiveMaxName       = 64
	archiveBufferBytes   = 1 << 20
)

// ReadArchiveEnvelope reads only the uncompressed magic and descriptor. offset
// is the start of the compressed member stream.
func ReadArchiveEnvelope(ctx context.Context, file ArchiveReader) (magic string, descriptor []byte, offset int64, err error) {
	if err = ctx.Err(); err != nil {
		return "", nil, 0, err
	}
	if file == nil {
		return "", nil, 0, archiveReadError("archive envelope missing", nil)
	}
	size := file.Size()
	if size < archiveEnvelopeBytes {
		return "", nil, 0, archiveReadError("archive envelope missing", nil)
	}
	r := contextReader{ctx, io.NewSectionReader(file, 0, size)}
	var header [archiveEnvelopeBytes]byte
	if _, err = io.ReadFull(r, header[:]); err != nil {
		return "", nil, 0, archiveReadError("archive envelope", err)
	}
	magic = string(header[:8])
	if magic != ArchiveMagicFull && magic != ArchiveMagicDiff {
		return "", nil, 0, fmt.Errorf("%w: unknown archive magic", ErrCorrupt)
	}
	length := binary.LittleEndian.Uint64(header[8:])
	if length == 0 || length > archiveMaxDescriptor || length > uint64(size-archiveEnvelopeBytes) {
		return "", nil, 0, fmt.Errorf("%w: invalid archive descriptor length", ErrCorrupt)
	}
	descriptor = make([]byte, int(length))
	if _, err = io.ReadFull(r, descriptor); err != nil {
		return "", nil, 0, archiveReadError("archive descriptor", err)
	}
	if !json.Valid(descriptor) {
		return "", nil, 0, fmt.Errorf("%w: invalid archive descriptor JSON", ErrCorrupt)
	}
	return magic, descriptor, archiveEnvelopeBytes + int64(length), nil
}

func archiveReadError(part string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrCorrupt, part, err)
	}
	return fmt.Errorf("%w: %s", ErrCorrupt, part)
}

func validArchiveName(name string) bool {
	return len(name) >= 1 && len(name) <= archiveMaxName && name != "." && name != ".." && !strings.ContainsAny(name, "/\\\x00")
}

func validArchiveExtent(offset, length, previousEnd, size uint64) bool {
	return length > 0 && offset >= previousEnd && offset <= size && length <= size-offset &&
		offset%SparsePageSize == 0 && (length%SparsePageSize == 0 || offset+length == size)
}

// SingleZstdFrameReader exposes one archive stream of standard zstd frames.
// Skippable frames and empty continuation frames are not archive data. The
// zstd decoder validates block contents, frame sizes and optional checksums.
type SingleZstdFrameReader struct {
	Source                       io.Reader
	header                       [zstd.HeaderMaxSize]byte
	pending                      []byte
	remaining                    int64
	started, last, checksum, end bool
	needData, done               bool
	err                          error
}

// Done reports whether source EOF was seen at a valid frame boundary.
func (r *SingleZstdFrameReader) Done() bool { return r.done }

func (r *SingleZstdFrameReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.err != nil {
		return 0, r.err
	}
	for {
		if len(r.pending) != 0 {
			n := copy(p, r.pending)
			r.pending = r.pending[n:]
			return n, nil
		}
		if r.remaining > 0 {
			n, err := r.Source.Read(p[:min(int64(len(p)), r.remaining)])
			r.remaining -= int64(n)
			if err == io.EOF {
				if r.remaining != 0 {
					err = io.ErrUnexpectedEOF
				} else {
					err = nil // verify the rest of the frame before returning EOF
				}
			}
			r.err = err
			return n, err
		}
		if !r.started || r.end {
			r.err = r.readHeader()
			if r.err != nil {
				r.done = r.err == io.EOF
				return 0, r.err
			}
			continue
		}
		if r.last {
			if r.needData {
				return r.fail(archiveReadError("empty zstd continuation frame", nil))
			}
			r.end = true
			if r.checksum {
				r.remaining = 4
			}
			continue
		}
		block := r.header[:3]
		if _, err := io.ReadFull(r.Source, block); err != nil {
			return r.fail(archiveReadError("zstd block header", err))
		}
		h := uint32(block[0]) | uint32(block[1])<<8 | uint32(block[2])<<16
		r.last = h&1 != 0
		r.remaining = int64(h >> 3)
		r.pending = block
		kind := (h >> 1) & 3
		switch kind {
		case 0, 1:
			r.needData = r.needData && r.remaining == 0
			if kind == 1 { // RLE has one wire byte regardless of logical size.
				r.remaining = 1
			}
		case 2:
			if r.needData && r.remaining > 0 {
				// With no declared frame size, inspect just the literals header.
				prefix := r.header[3 : 3+min(5, r.remaining)]
				if _, err := io.ReadFull(r.Source, prefix); err != nil {
					return r.fail(archiveReadError("zstd literals header", err))
				}
				r.needData = !compressedBlockHasData(prefix, r.remaining)
				r.pending = r.header[:3+len(prefix)]
				r.remaining -= int64(len(prefix))
			}
		case 3:
			return r.fail(archiveReadError("invalid zstd block type", nil))
		}
	}
}

// A compressed block can have zero literals and zero sequences. The literals
// header gives both the regenerated size and where sequences start (RFC 8878,
// section 3.1.1.3). The decoder still validates the block itself.
func compressedBlockHasData(prefix []byte, size int64) bool {
	kind, format := prefix[0]&3, prefix[0]>>2&3
	n := [...]int64{1, 2, 1, 3}[format] // raw or RLE literals
	if kind >= 2 {
		n = [...]int64{3, 3, 4, 5}[format] // compressed or treeless literals
	}
	if size <= n {
		return false
	}
	var fields uint64
	for i, b := range prefix[:n] {
		fields |= uint64(b) << (8 * i)
	}
	if n == 1 {
		fields >>= 3
	} else {
		fields >>= 4
	}
	wireSize := int64(kind) // With zero literals: no raw bytes, one RLE byte.
	if kind >= 2 {
		width := [...]uint{10, 10, 14, 18}[format]
		wireSize = int64(fields >> width)
		fields &= 1<<width - 1
	}
	// A nonzero sequence count requires a modes byte and a bitstream too.
	return fields != 0 || size-n-wireSize > 2
}

func (r *SingleZstdFrameReader) fail(err error) (int, error) {
	r.err = err
	return 0, err
}

func (r *SingleZstdFrameReader) readHeader() error {
	for n := 1; n <= len(r.header); n++ {
		if _, err := io.ReadFull(r.Source, r.header[n-1:n]); err != nil {
			// The first byte doubles as the EOF probe after a complete frame.
			if r.end && n == 1 && err == io.EOF {
				return io.EOF
			}
			return archiveReadError("zstd frame header", err)
		}
		var h zstd.Header
		err := h.Decode(r.header[:n])
		if err == io.ErrUnexpectedEOF {
			continue
		}
		if err != nil || h.Skippable {
			return archiveReadError("invalid zstd frame", err)
		}
		if r.end && h.HasFCS && h.FrameContentSize == 0 {
			return archiveReadError("empty zstd continuation frame", nil)
		}
		r.needData = r.end && !h.HasFCS
		r.started, r.checksum = true, h.HasCheckSum
		r.last, r.end = false, false
		r.pending = r.header[:n]
		return nil
	}
	return archiveReadError("invalid zstd header", nil)
}
