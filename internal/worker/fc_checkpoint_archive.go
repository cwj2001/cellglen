package worker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/sys/unix"
)

const (
	fcArchiveMagic       = "FCSPRS2\n"
	fcArchiveEnd         = uint64(0x32444e4543465350)
	fcExtentEnd          = ^uint64(0)
	fcArchiveBufferSize  = 1 << 20
	fcSparsePageSize     = 4096
	fcDecoderConcurrency = 4
)

func fcWriteUint64(w io.Writer, value uint64) error {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], value)
	_, err := w.Write(b[:])
	return err
}

func fcReadUint64(r io.Reader) (uint64, error) {
	var b [8]byte
	_, err := io.ReadFull(r, b[:])
	return binary.LittleEndian.Uint64(b[:]), err
}

func fcWriteArchiveDescriptor(w io.Writer, descriptor []byte) error {
	if len(descriptor) < 1 || len(descriptor) > 1<<16 {
		return errors.New("checkpoint descriptor size invalid")
	}
	if _, err := io.WriteString(w, fcArchiveMagic); err != nil {
		return err
	}
	if err := fcWriteUint64(w, uint64(len(descriptor))); err != nil {
		return err
	}
	_, err := w.Write(descriptor)
	return err
}

// The envelope is deliberately outside compression: inspecting identity never
// initializes a decoder or reads ahead into the member stream.
func fcReadArchiveDescriptor(ctx context.Context, file checkpointstore.ArchiveReader) (fcCheckpointDescriptor, []byte, int64, error) {
	var d fcCheckpointDescriptor
	if file == nil || file.Size() < 16 {
		return d, nil, 0, errors.New("archive managed reader invalid")
	}
	r := archiveContextReader{ctx, io.NewSectionReader(file, 0, file.Size())}
	var magic [8]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil || string(magic[:]) != fcArchiveMagic {
		return d, nil, 0, errors.New("checkpoint archive format invalid")
	}
	size, err := fcReadUint64(r)
	if err != nil || size < 1 || size > 1<<16 {
		return d, nil, 0, errors.New("checkpoint descriptor size invalid")
	}
	encoded := make([]byte, int(size))
	if _, err = io.ReadFull(r, encoded); err != nil || json.Unmarshal(encoded, &d) != nil || !d.valid() {
		return d, nil, 0, errors.New("checkpoint descriptor invalid")
	}
	return d, encoded, 16 + int64(size), nil
}

func fcWriteMember(ctx context.Context, w io.Writer, name string, file *os.File, size int64, buffer []byte) error {
	if err := fcWriteUint64(w, uint64(len(name))); err != nil {
		return err
	}
	if _, err := io.WriteString(w, name); err != nil {
		return err
	}
	if err := fcWriteUint64(w, uint64(size)); err != nil {
		return err
	}
	var zero [fcSparsePageSize]byte
	for offset := int64(0); offset < size; {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := unix.Seek(int(file.Fd()), offset, unix.SEEK_DATA)
		if errors.Is(err, unix.ENXIO) {
			break
		}
		if err != nil {
			return err
		}
		hole, err := unix.Seek(int(file.Fd()), data, unix.SEEK_HOLE)
		if err != nil || data < offset || hole <= data || data >= size {
			return errors.New("checkpoint sparse file layout changed")
		}
		hole = min(hole, size)
		// Filesystems may report sub-page data/hole boundaries. Include the
		// surrounding hole bytes in zero detection so emitted runs always
		// start on 4 KiB boundaries and end there unless they reach EOF.
		data -= data % fcSparsePageSize
		if tail := hole % fcSparsePageSize; tail != 0 {
			hole += min(fcSparsePageSize-tail, size-hole)
		}
		for pos := data; pos < hole; {
			if err := ctx.Err(); err != nil {
				return err
			}
			n := int(min(int64(len(buffer)), hole-pos))
			if _, err := file.ReadAt(buffer[:n], pos); err != nil {
				return err
			}
			for start := 0; start < n; {
				end := min(start+fcSparsePageSize, n)
				if bytes.Equal(buffer[start:end], zero[:end-start]) {
					start = end
					continue
				}
				for end < n {
					next := min(end+fcSparsePageSize, n)
					if bytes.Equal(buffer[end:next], zero[:next-end]) {
						break
					}
					end = next
				}
				if err := fcWriteUint64(w, uint64(pos)+uint64(start)); err != nil {
					return err
				}
				if err := fcWriteUint64(w, uint64(end-start)); err != nil {
					return err
				}
				if _, err := w.Write(buffer[start:end]); err != nil {
					return err
				}
				start = end
			}
			pos += int64(n)
		}
		offset = hole
	}
	return errors.Join(fcWriteUint64(w, fcExtentEnd), fcWriteUint64(w, 0))
}

// fcReadArchive performs the only member decode/validation pass, into a private
// staging directory. The caller verifies the graph before publishing complete.
func fcReadArchive(ctx context.Context, file checkpointstore.ArchiveReader, identity checkpointstore.RuntimeIdentity, destination string) (fcCheckpointDescriptor, CheckpointGraph, error) {
	d, encoded, offset, err := fcReadArchiveDescriptor(ctx, file)
	var graph CheckpointGraph
	if err != nil {
		return d, graph, err
	}
	if !d.matchesDisk(identity.DiskSizeMB) {
		return d, graph, errors.New("checkpoint rootfs raw device length does not match runtime geometry")
	}
	raw := io.NewSectionReader(file, offset, file.Size()-offset)
	frame := &fcZstdFrameReader{source: archiveContextReader{ctx, raw}}
	decoder, err := zstd.NewReader(frame, zstd.WithDecoderConcurrency(fcDecoderConcurrency), zstd.WithDecoderMaxMemory(64<<20), zstd.WithDecoderMaxWindow(64<<20))
	if err != nil {
		return d, graph, err
	}
	defer decoder.Close()
	r := bufio.NewReaderSize(decoder, fcArchiveBufferSize)
	count, err := fcReadUint64(r)
	if err != nil || count != uint64(len(fcCheckpointFiles)) {
		return d, graph, errors.New("checkpoint member count invalid")
	}
	buffer := make([]byte, fcArchiveBufferSize)
	for _, name := range fcCheckpointFiles {
		nameSize, err := fcReadUint64(r)
		if err != nil || nameSize != uint64(len(name)) {
			return d, graph, errors.New("checkpoint member name invalid")
		}
		var memberName [32]byte
		if _, err = io.ReadFull(r, memberName[:int(nameSize)]); err != nil || string(memberName[:int(nameSize)]) != name {
			return d, graph, errors.New("checkpoint member order invalid")
		}
		size, err := fcReadUint64(r)
		if err != nil || size != uint64(d.Sizes[name]) {
			return d, graph, errors.New("checkpoint member size invalid")
		}
		out, err := os.OpenFile(filepath.Join(destination, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, firecracker.RestoreInputMode)
		if err != nil {
			return d, graph, err
		}
		// The node Home, not a restrictive umask, protects jailed restore inputs.
		err = out.Chmod(firecracker.RestoreInputMode)
		if err == nil {
			err = fcReadExtents(r, out, size, buffer)
		}
		if err == nil {
			err = out.Truncate(int64(size))
		}
		if err == nil {
			err = out.Sync()
		}
		err = errors.Join(err, out.Close())
		if err != nil {
			return d, graph, err
		}
	}
	end, err := fcReadUint64(r)
	if err != nil || end != fcArchiveEnd {
		return d, graph, errors.New("checkpoint archive end missing")
	}
	if _, err = r.ReadByte(); err != io.EOF {
		return d, graph, errors.New("checkpoint archive trailing data")
	}
	out, err := os.OpenFile(filepath.Join(destination, fcDescriptorName), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return d, graph, err
	}
	_, err = out.Write(encoded)
	if err = errors.Join(err, out.Sync(), out.Close()); err != nil {
		return d, graph, err
	}
	return d, fcCheckpointGraph(fcEvidence(encoded, "", identity), time.Unix(0, 0)), nil
}

func fcReadExtents(r io.Reader, out *os.File, size uint64, buffer []byte) error {
	var end uint64
	for {
		offset, err := fcReadUint64(r)
		if err != nil {
			return errors.New("checkpoint extent terminator missing")
		}
		length, err := fcReadUint64(r)
		if err != nil {
			return err
		}
		if offset == fcExtentEnd && length == 0 {
			return nil
		}
		if length == 0 {
			return errors.New("checkpoint zero-length extent")
		}
		// Positive, nonoverlapping extents imply strictly increasing offsets
		// and a total no greater than size. Subtraction avoids offset+len wrap.
		if offset < end {
			return errors.New("checkpoint overlapping or out-of-order extent")
		}
		if offset > size || length > size-offset {
			return errors.New("checkpoint extent outside member")
		}
		end = offset + length
		// Format granularity bounds both record count and pwrite calls to
		// roughly one per 4 KiB. Only the member's final tail may be shorter.
		if offset%fcSparsePageSize != 0 {
			return errors.New("checkpoint extent offset unaligned")
		}
		if length%fcSparsePageSize != 0 && end != size {
			return errors.New("checkpoint non-tail extent length unaligned")
		}
		for length > 0 {
			n := int(min(uint64(len(buffer)), length))
			if _, err = io.ReadFull(r, buffer[:n]); err != nil {
				return err
			}
			if _, err = out.WriteAt(buffer[:n], int64(offset)); err != nil {
				return err
			}
			offset += uint64(n)
			length -= uint64(n)
		}
	}
}

// Restrict zstd to exactly one frame, including its checksum. Otherwise its
// concatenated-frame support would silently accept trailing empty/skippable
// frames. Only framing headers are buffered here; zstd validates their content.
type fcZstdFrameReader struct {
	source                        io.Reader
	header                        [zstd.HeaderMaxSize]byte
	pending                       []byte
	remaining                     int64
	started, last, checksum, done bool
}

func (r *fcZstdFrameReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(r.pending) > 0 {
		n := copy(p, r.pending)
		r.pending = r.pending[n:]
		return n, nil
	}
	if r.remaining > 0 {
		n, err := r.source.Read(p[:min(int64(len(p)), r.remaining)])
		r.remaining -= int64(n)
		return n, err
	}
	if r.done {
		var extra [1]byte
		if _, err := io.ReadFull(r.source, extra[:]); err != io.EOF {
			return 0, errors.New("checkpoint compressed trailing data")
		}
		return 0, io.EOF
	}
	if !r.started {
		var header [zstd.HeaderMaxSize]byte
		for n := 1; n <= len(header); n++ {
			if _, err := io.ReadFull(r.source, header[n-1:n]); err != nil {
				return 0, err
			}
			var h zstd.Header
			err := h.Decode(header[:n])
			if err == io.ErrUnexpectedEOF {
				continue
			}
			if err != nil || h.Skippable {
				return 0, errors.New("checkpoint zstd frame invalid")
			}
			r.started, r.checksum = true, h.HasCheckSum
			copy(r.header[:], header[:n])
			r.pending = r.header[:n]
			return r.Read(p)
		}
		return 0, errors.New("checkpoint zstd header invalid")
	}
	if r.last {
		r.done = true
		if r.checksum {
			r.remaining = 4
		}
		return r.Read(p)
	}
	var block [3]byte
	if _, err := io.ReadFull(r.source, block[:]); err != nil {
		return 0, err
	}
	h := uint32(block[0]) | uint32(block[1])<<8 | uint32(block[2])<<16
	r.last = h&1 != 0
	r.remaining = int64(h >> 3)
	switch (h >> 1) & 3 {
	case 1: // RLE blocks have one compressed byte regardless of logical size.
		r.remaining = 1
	case 3:
		return 0, errors.New("checkpoint zstd block invalid")
	}
	copy(r.header[:], block[:])
	r.pending = r.header[:len(block)]
	return r.Read(p)
}
