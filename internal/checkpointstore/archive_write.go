package checkpointstore

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/klauspost/compress/zstd"
)

// ArchiveSourceMember names a file to include in a full archive.
type ArchiveSourceMember struct {
	Name, Path string
}

// DiffSourceMember names a target file and, for overlay mode, its base file.
type DiffSourceMember struct {
	Name, TargetPath, BasePath string
	Mode                       uint8
}

// DiffArchiveWriter writes members and extents in wire order. Callers must end
// each member before starting another, and Close completes the archive without
// closing the underlying writer. An error leaves the archive incomplete.
type DiffArchiveWriter struct {
	encoder   io.WriteCloser
	stream    *bufio.Writer
	diff      bool
	remaining int
	names     map[string]struct{}
	size, end uint64
	closed    bool
	err       error
}

// NewDiffArchiveWriterWithWorkers selects compression as in Config.ParallelZstdWorkers.
func NewDiffArchiveWriterWithWorkers(out io.Writer, descriptor []byte, memberCount, workers int) (*DiffArchiveWriter, error) {
	return NewArchiveWriterWithWorkers(out, descriptor, memberCount, ArchiveMagicDiff, workers)
}

func resolveArchiveZstdWorkers(configured int) (int, error) {
	if configured < 0 || configured > 64 {
		return 0, ErrInvalid
	}
	if configured != 0 {
		return configured, nil
	}
	procs := runtime.GOMAXPROCS(0)
	if min(runtime.NumCPU(), procs) < 2 {
		return 1, nil
	}
	return min(procs, 8), nil
}

// NewArchiveWriterWithWorkers writes either sparse archive format.
func NewArchiveWriterWithWorkers(out io.Writer, descriptor []byte, count int, magic string, configured int) (*DiffArchiveWriter, error) {
	if magic != ArchiveMagicFull && magic != ArchiveMagicDiff {
		return nil, ErrInvalid
	}
	workers, err := resolveArchiveZstdWorkers(configured)
	if err != nil {
		return nil, err
	}
	if count < 1 || count > archiveMaxMembers {
		return nil, fmt.Errorf("%w: invalid archive member count", ErrInvalid)
	}
	if len(descriptor) < 1 || len(descriptor) > archiveMaxDescriptor || !json.Valid(descriptor) {
		return nil, fmt.Errorf("%w: invalid archive descriptor", ErrInvalid)
	}
	var header [archiveEnvelopeBytes]byte
	copy(header[:], magic)
	binary.LittleEndian.PutUint64(header[8:], uint64(len(descriptor)))
	for _, part := range [][]byte{header[:], descriptor} {
		n, err := out.Write(part)
		if err != nil {
			return nil, err
		}
		if n != len(part) {
			return nil, io.ErrShortWrite
		}
	}
	var encoder io.WriteCloser
	if workers >= 2 {
		encoder, err = NewParZstdWriter(out, ParZstdOptions{Workers: workers, Level: zstd.SpeedFastest})
	} else {
		encoder, err = zstd.NewWriter(out, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
	}
	if err != nil {
		return nil, err
	}
	w := &DiffArchiveWriter{
		encoder: encoder, stream: bufio.NewWriterSize(encoder, 64<<10), diff: magic == ArchiveMagicDiff,
		remaining: count, names: make(map[string]struct{}, count),
	}
	w.writeUint64(uint64(count))
	return w, nil
}

func (w *DiffArchiveWriter) BeginMember(name string, logicalSize int64, mode uint8) error {
	if err := w.writable(); err != nil {
		return err
	}
	if w.size != 0 || w.remaining == 0 || !validArchiveName(name) || logicalSize < 1 || mode > ArchiveMemberModeOverlay {
		return w.fail("invalid archive member")
	}
	if _, exists := w.names[name]; exists {
		return w.fail("duplicate archive member")
	}
	w.names[name] = struct{}{}
	w.size = uint64(logicalSize)
	w.end = 0
	w.writeUint64(uint64(len(name)))
	if w.err == nil {
		_, w.err = w.stream.WriteString(name)
	}
	w.writeUint64(w.size)
	if w.diff && w.err == nil {
		w.err = w.stream.WriteByte(mode)
	}
	return w.err
}

func (w *DiffArchiveWriter) WriteExtent(offset int64, data []byte) error {
	if err := w.beginExtent(offset, int64(len(data))); err != nil {
		return err
	}
	_, w.err = w.stream.Write(data)
	return w.err
}

// WriteExtentFrom reads exactly length bytes from r for a single extent.
func (w *DiffArchiveWriter) WriteExtentFrom(offset, length int64, r io.Reader) error {
	if err := w.beginExtent(offset, length); err != nil {
		return err
	}
	_, w.err = io.CopyN(w.stream, r, length)
	if w.err == io.EOF {
		w.err = io.ErrUnexpectedEOF
	}
	return w.err
}

func (w *DiffArchiveWriter) beginExtent(offset, length int64) error {
	if err := w.writable(); err != nil {
		return err
	}
	if offset < 0 || length < 0 || !validArchiveExtent(uint64(offset), uint64(length), w.end, w.size) {
		return w.fail("invalid archive extent")
	}
	w.writePair(uint64(offset), uint64(length))
	w.end = uint64(offset) + uint64(length)
	return w.err
}

func (w *DiffArchiveWriter) EndMember() error {
	if err := w.writable(); err != nil {
		return err
	}
	if w.size == 0 {
		return w.fail("no open archive member")
	}
	w.writePair(ExtentEnd, 0)
	w.size = 0
	w.remaining--
	return w.err
}

func (w *DiffArchiveWriter) Close() error {
	if w.closed {
		return w.err
	}
	if w.err == nil {
		if w.remaining != 0 {
			w.fail("incomplete archive member list")
		} else {
			w.writeUint64(ArchiveEnd)
			if w.err == nil {
				w.err = w.stream.Flush()
			}
		}
	}
	if err := w.encoder.Close(); w.err == nil {
		w.err = err
	}
	w.closed = true
	return w.err
}

func (w *DiffArchiveWriter) writable() error {
	if w.closed {
		return os.ErrClosed
	}
	return w.err
}

func (w *DiffArchiveWriter) fail(reason string) error {
	w.err = fmt.Errorf("%w: %s", ErrInvalid, reason)
	return w.err
}

func (w *DiffArchiveWriter) writeUint64(value uint64) {
	if w.err == nil {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], value)
		_, w.err = w.stream.Write(b[:])
	}
}

func (w *DiffArchiveWriter) writePair(offset, length uint64) {
	if w.err == nil {
		var b [16]byte
		binary.LittleEndian.PutUint64(b[:8], offset)
		binary.LittleEndian.PutUint64(b[8:], length)
		_, w.err = w.stream.Write(b[:])
	}
}

// WriteFullArchive writes a sparse full archive, omitting holes and zero pages.
func WriteFullArchive(ctx context.Context, out io.Writer, descriptor []byte, members []ArchiveSourceMember) error {
	return WriteFullArchiveWithWorkers(ctx, out, descriptor, members, 0)
}

// WriteFullArchive packs a full archive with the store's compression settings.
func (s *Store) WriteFullArchive(ctx context.Context, out io.Writer, descriptor []byte, members []ArchiveSourceMember) error {
	return WriteFullArchiveWithWorkers(ctx, out, descriptor, members, s.config.ParallelZstdWorkers)
}

// WriteFullArchiveWithWorkers selects compression as in Config.ParallelZstdWorkers.
func WriteFullArchiveWithWorkers(ctx context.Context, out io.Writer, descriptor []byte, members []ArchiveSourceMember, workers int) error {
	w, err := NewArchiveWriterWithWorkers(out, descriptor, len(members), ArchiveMagicFull, workers)
	if err != nil {
		return err
	}
	defer w.Close()
	var buffers archiveExtentBuffers
	for _, member := range members {
		if err := writeArchiveFileMember(ctx, w, DiffSourceMember{Name: member.Name, TargetPath: member.Path}, &buffers); err != nil {
			return err
		}
	}
	return w.Close()
}

// WriteDiffArchiveFromFiles writes changed pages for overlays and nonzero pages
// for replace members. Overlay target and base files must have the same size.
func WriteDiffArchiveFromFiles(ctx context.Context, out io.Writer, descriptor []byte, members []DiffSourceMember) error {
	return WriteDiffArchiveFromFilesWithWorkers(ctx, out, descriptor, members, 0)
}

// WriteDiffArchive packs a diff archive with the store's compression settings.
func (s *Store) WriteDiffArchive(ctx context.Context, out io.Writer, descriptor []byte, members []DiffSourceMember) error {
	return WriteDiffArchiveFromFilesWithWorkers(ctx, out, descriptor, members, s.config.ParallelZstdWorkers)
}

// WriteDiffArchiveFromFilesWithWorkers selects compression as in Config.ParallelZstdWorkers.
func WriteDiffArchiveFromFilesWithWorkers(ctx context.Context, out io.Writer, descriptor []byte, members []DiffSourceMember, workers int) error {
	w, err := NewDiffArchiveWriterWithWorkers(out, descriptor, len(members), workers)
	if err != nil {
		return err
	}
	defer w.Close()
	var buffers archiveExtentBuffers
	for _, member := range members {
		if err := writeArchiveFileMember(ctx, w, member, &buffers); err != nil {
			return err
		}
	}
	return w.Close()
}

func writeArchiveFileMember(ctx context.Context, w *DiffArchiveWriter, member DiffSourceMember, buffers *archiveExtentBuffers) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	target, size, err := openArchiveSource(member.TargetPath)
	if err != nil {
		return err
	}
	defer target.Close()
	if err = w.BeginMember(member.Name, size, member.Mode); err != nil {
		return err
	}
	var base *os.File
	if member.Mode == ArchiveMemberModeOverlay {
		var baseSize int64
		base, baseSize, err = openArchiveSource(member.BasePath)
		if err != nil {
			return err
		}
		defer base.Close()
		if size != baseSize {
			return fmt.Errorf("%w: overlay %q target and base sizes differ", ErrInvalid, member.Name)
		}
	}
	if err = buffers.writeExtents(ctx, w, target, base, size); err != nil {
		return err
	}
	return w.EndMember()
}

type archiveExtentBuffers struct{ data, base []byte }

func (b *archiveExtentBuffers) writeExtents(ctx context.Context, w *DiffArchiveWriter, target, base *os.File, size int64) error {
	var zero [SparsePageSize]byte
	var targetStart, targetEnd, baseStart, baseEnd int64
	for pos := int64(0); pos < size; {
		if err := ctx.Err(); err != nil {
			return err
		}
		var err error
		if pos >= targetEnd {
			targetStart, targetEnd, err = sparseDataRange(target, pos, size)
			if err != nil {
				return err
			}
		}
		start, end := targetStart, targetEnd
		// A hole over data in the base is a change to zero. Visit the
		// union of sparse ranges so shared holes need no reads.
		if base != nil {
			if pos >= baseEnd {
				baseStart, baseEnd, err = sparseDataRange(base, pos, size)
				if err != nil {
					return err
				}
			}
			if baseStart < start {
				start, end = baseStart, baseEnd
			}
		}
		for pos = max(pos, start); pos < end; {
			if err := ctx.Err(); err != nil {
				return err
			}
			if capacity := min(size, archiveBufferBytes); int64(len(b.data)) < capacity {
				b.data = make([]byte, capacity)
			}
			data := b.data[:min(int64(len(b.data)), end-pos)]
			if _, err = target.ReadAt(data, pos); err != nil {
				return err
			}
			var ref []byte
			if base != nil {
				if len(b.base) < len(b.data) {
					b.base = make([]byte, len(b.data))
				}
				ref = b.base[:len(data)]
				if _, err = base.ReadAt(ref, pos); err != nil {
					return err
				}
			}
			run := -1
			for i := 0; i < len(data); i += SparsePageSize {
				stop := min(i+SparsePageSize, len(data))
				other := zero[:stop-i]
				if ref != nil {
					other = ref[i:stop]
				}
				if !bytes.Equal(data[i:stop], other) {
					if run == -1 {
						run = i
					}
				} else if run != -1 {
					if err = w.WriteExtent(pos+int64(run), data[run:i]); err != nil {
						return err
					}
					run = -1
				}
			}
			if run != -1 {
				if err = w.WriteExtent(pos+int64(run), data[run:]); err != nil {
					return err
				}
			}
			pos += int64(len(data))
		}
	}
	return ctx.Err()
}
