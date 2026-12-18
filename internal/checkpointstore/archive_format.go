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

// SingleZstdFrameReader exposes one zstd frame and rejects any additional
// bytes, including skippable frames. The zstd decoder validates block content
// and the optional checksum; this reader only interprets framing headers.
type SingleZstdFrameReader struct {
	Source                       io.Reader
	header                       [zstd.HeaderMaxSize]byte
	pending                      []byte
	remaining                    int64
	started, last, checksum, end bool
	done                         bool
	err                          error
}

// Done reports whether the end of the single frame and source EOF were seen.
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
		if r.end {
			if !r.done {
				var extra [1]byte
				if _, err := io.ReadFull(r.Source, extra[:]); err != io.EOF {
					return r.fail(archiveReadError("archive compressed trailing data", err))
				}
				r.done = true
			}
			return 0, io.EOF
		}
		if !r.started {
			if err := r.readHeader(); err != nil {
				return r.fail(err)
			}
			continue
		}
		if r.last {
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
		switch (h >> 1) & 3 {
		case 1: // RLE has one compressed byte regardless of logical size.
			r.remaining = 1
		case 3:
			return r.fail(archiveReadError("invalid zstd block type", nil))
		}
		r.pending = block
	}
}

func (r *SingleZstdFrameReader) fail(err error) (int, error) {
	r.err = err
	return 0, err
}

func (r *SingleZstdFrameReader) readHeader() error {
	for n := 1; n <= len(r.header); n++ {
		if _, err := io.ReadFull(r.Source, r.header[n-1:n]); err != nil {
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
		r.started, r.checksum = true, h.HasCheckSum
		r.pending = r.header[:n]
		return nil
	}
	return archiveReadError("invalid zstd header", nil)
}
