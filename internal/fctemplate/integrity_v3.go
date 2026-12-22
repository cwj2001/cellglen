package fctemplate

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/cwj2001/cellglen/internal/startup"
)

const (
	SchemaV3         = "firecracker.template/3"
	ChunkSizeV3      = 4 * MiB
	MaxManifestBytes = 2 << 20
	pageSizeV3       = 4096
	recordCharsV3    = 64 // 48 bytes, base64 without padding
)

// ArtifactDigestV3 is the per-file view of a v3 manifest. The wire format
// shares chunkSize across artifacts and keeps the existing byte and pin fields.
// Chunks is a sorted, base64-encoded sequence of nonempty stripe records. It
// is immutable and comparable, like the rest of Manifest. Even 4096 occupied
// stripes (16 GiB) take only 256 KiB. No allocation map is part of identity.
type ArtifactDigestV3 struct {
	Bytes      int64
	ChunkSize  int64
	Chunks     string
	RootSHA256 string
}

// Both tree levels use (offset, length, SHA-256), with unsigned big-endian
// byte counts and raw hashes. Missing intervals are exactly zero. Within a
// stripe offsets are relative and leaves are nonzero 4 KiB pages (or the
// short final page). This also skips holes in a widely scattered snapshot.
type recordV3 [16 + sha256.Size]byte

func (r *recordV3) setRange(off, length int64) {
	binary.BigEndian.PutUint64(r[:8], uint64(off))
	binary.BigEndian.PutUint64(r[8:16], uint64(length))
}

func rootHashV3(size int64) hash.Hash {
	h := sha256.New()
	h.Write([]byte(SchemaV3 + "\x00"))
	var header [16]byte
	binary.BigEndian.PutUint64(header[:8], uint64(size))
	binary.BigEndian.PutUint64(header[8:], uint64(ChunkSizeV3))
	h.Write(header[:])
	return h
}

func (d ArtifactDigestV3) root() (string, error) {
	if d.Bytes < 1 || d.ChunkSize != ChunkSizeV3 || len(d.Chunks)%recordCharsV3 != 0 || len(d.Chunks) > MaxManifestBytes {
		return "", errors.New("invalid Firecracker template chunk table")
	}
	h := rootHashV3(d.Bytes)
	var r recordV3
	var end int64
	for s := d.Chunks; s != ""; s = s[recordCharsV3:] {
		n, err := base64.StdEncoding.Decode(r[:], []byte(s[:recordCharsV3]))
		off := int64(binary.BigEndian.Uint64(r[:8]))
		length := int64(binary.BigEndian.Uint64(r[8:16]))
		if err != nil || n != len(r) || off < end || off >= d.Bytes || off%ChunkSizeV3 != 0 || length != min(ChunkSizeV3, d.Bytes-off) {
			return "", errors.New("invalid Firecracker template chunk record")
		}
		h.Write(r[:])
		end = off + length
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

var errMismatchV3 = errors.New("Firecracker template size or chunk SHA256 mismatch")

// VerifyArtifactV3 checks a pinned descriptor against a root alone. Checkpoint
// bases retain the root, not another copy of the manifest's chunk table.
func VerifyArtifactV3(ctx context.Context, f *os.File, size int64, root string) error {
	return verifyV3(ctx, f, size, root, nil)
}

func verifyV3(ctx context.Context, f *os.File, size int64, root string, chunks *string) error {
	before, err := statArtifact(f)
	if err != nil {
		return err
	}
	if before.size != size {
		return errMismatchV3
	}
	h := rootHashV3(size)
	err = scanV3(ctx, f, size, nil, chunks, func(r recordV3) error {
		h.Write(r[:])
		return nil
	})
	if err != nil {
		return err
	}
	after, err := statArtifact(f)
	if err != nil {
		return err
	}
	if before != after {
		return errors.New("template artifact changed during validation")
	}
	if hex.EncodeToString(h.Sum(nil)) != root {
		return errMismatchV3
	}
	return nil
}

func measureChunksV3(ctx context.Context, f artifactReader, size int64, dst *os.File) (string, error) {
	if dst != nil {
		if err := dst.Truncate(size); err != nil {
			return "", err
		}
	}
	var table strings.Builder
	err := scanV3(ctx, f, size, dst, nil, func(r recordV3) error {
		if table.Len()+recordCharsV3 > MaxManifestBytes {
			return errors.New("Firecracker template chunk table too large")
		}
		var encoded [recordCharsV3]byte
		base64.StdEncoding.Encode(encoded[:], r[:])
		table.Write(encoded[:])
		return nil
	})
	return table.String(), err
}

type stripeV3 struct {
	off, data, end int64
	sum, want      recordV3 // a zero record means an omitted stripe
}

// scanV3 never derives work from the claimed layout. Schedule every stripe
// intersecting real data, including allocated zeros in a declared gap. Batch
// results so neither RAM nor goroutine count depends on the logical size.
func scanV3(ctx context.Context, f artifactReader, size int64, dst *os.File, expected *string, emit func(recordV3) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var want string
	if expected != nil {
		want = *expected // already checked for canonical order and record lengths
	}
	const batch = 128
	stripes := make([]stripeV3, 0, min(batch, 1+(size-1)/ChunkSizeV3))
	limit := min(runtime.GOMAXPROCS(0), 8)
	var pos, data, end int64
	for pos < size {
		stripes = stripes[:0]
		for pos < size && len(stripes) < batch {
			if err := ctx.Err(); err != nil {
				return err
			}
			if pos >= end {
				var err error
				data, end, err = nextDataRange(f, pos, size)
				if err != nil {
					return err
				}
				if data == size {
					pos = size
					break
				}
				pos = data - data%ChunkSizeV3
			}
			s := stripeV3{off: pos, data: max(pos, data), end: end}
			if want != "" {
				var r recordV3
				base64.StdEncoding.Decode(r[:], []byte(want[:recordCharsV3]))
				off := int64(binary.BigEndian.Uint64(r[:8]))
				if off < pos {
					return errMismatchV3
				}
				if off == pos {
					s.want, want = r, want[recordCharsV3:]
				}
			}
			stripes = append(stripes, s)
			pos += min(ChunkSizeV3, size-pos)
		}
		err := startup.Check(len(stripes), limit, func(i int) error {
			s := &stripes[i]
			err := s.hash(ctx, f, dst, size, expected != nil && s.want == (recordV3{}))
			if err == nil && expected != nil && s.sum != s.want {
				err = errMismatchV3
			}
			if err != nil {
				cancel(fmt.Errorf("stripe at %d: %w", s.off, err))
				return context.Cause(ctx)
			}
			return nil
		})
		if err != nil {
			return err
		}
		for i := range stripes {
			if r := stripes[i].sum; r != (recordV3{}) {
				if err := emit(r); err != nil {
					return err
				}
			}
		}
	}
	if want != "" {
		return errMismatchV3
	}
	return ctx.Err()
}

// Seek calls always use explicit offsets; ReadAt and WriteAt never depend on
// the shared descriptor position. Round data out to whole pages so even an
// unaligned filesystem extent cannot change the canonical leaf boundaries.
func (s *stripeV3) hash(ctx context.Context, f artifactReader, dst *os.File, size int64, hole bool) error {
	stop := s.off + min(ChunkSizeV3, size-s.off)
	data, end := s.data, s.end
	buf := hashBuffers.Get().(*[MiB]byte)
	defer hashBuffers.Put(buf)
	var h stripeHashV3
	for data < stop {
		pos := data - data%pageSizeV3
		for pos < min(end, stop) {
			if err := ctx.Err(); err != nil {
				return err
			}
			n := min(MiB, end-pos)
			n = min((n+pageSizeV3-1)&^int64(pageSizeV3-1), stop-pos)
			p := buf[:n]
			if _, err := f.ReadAt(p, pos); err != nil {
				return err
			}
			if err := h.pages(p, pos, dst, hole); err != nil {
				return err
			}
			pos += n
		}
		if pos == stop {
			break
		}
		var err error
		data, end, err = nextDataRange(f, pos, size)
		if err != nil {
			return err
		}
	}
	s.sum = h.record(s.off, stop-s.off)
	return nil
}

type stripeHashV3 struct {
	h    hash.Hash
	leaf recordV3
}

func (h *stripeHashV3) record(off, length int64) (r recordV3) {
	if h.h != nil {
		r.setRange(off, length)
		h.h.Sum(r[:16])
	}
	return r
}

// Consume page-aligned input once. A fresh, pre-sized destination needs only
// the coalesced nonzero runs. Neither holes nor allocated zeros enter SHA-256.
func (h *stripeHashV3) pages(p []byte, pos int64, dst *os.File, hole bool) error {
	start := 0
	for i := 0; i < len(p); i += pageSizeV3 {
		page := p[i:min(i+pageSizeV3, len(p))]
		if zeroPage(page) {
			if dst != nil && start < i {
				if _, err := dst.WriteAt(p[start:i], pos+int64(start)); err != nil {
					return err
				}
			}
			start = i + len(page)
			continue
		}
		if hole {
			return errMismatchV3
		}
		if h.h == nil {
			h.h = sha256.New()
			h.h.Write([]byte(SchemaV3 + "\x00stripe\x00"))
		}
		h.leaf.setRange(pos%ChunkSizeV3+int64(i), int64(len(page)))
		digest := sha256.Sum256(page)
		copy(h.leaf[16:], digest[:])
		h.h.Write(h.leaf[:])
	}
	if dst != nil && start < len(p) {
		_, err := dst.WriteAt(p[start:], pos+int64(start))
		return err
	}
	return nil
}

// VerifyStreamV3 verifies exactly size bytes of a sequential bundle member.
// If dst is supplied, replace its contents and restore the sparse layout.
func VerifyStreamV3(ctx context.Context, src io.Reader, dst *os.File, size int64, root string) error {
	if size < 1 {
		return errMismatchV3
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if dst != nil {
		// Zero runs are skipped, so no previous data may survive in the file.
		if err := dst.Truncate(0); err != nil {
			return err
		}
		if err := dst.Truncate(size); err != nil {
			return err
		}
	}
	buf := hashBuffers.Get().(*[MiB]byte)
	defer hashBuffers.Put(buf)
	h := rootHashV3(size)
	for off := int64(0); off < size; {
		var stripe stripeHashV3
		stop := off + min(ChunkSizeV3, size-off)
		for pos := off; pos < stop; {
			if err := ctx.Err(); err != nil {
				return err
			}
			p := buf[:min(MiB, stop-pos)]
			if _, err := io.ReadFull(src, p); err != nil {
				return err
			}
			if err := stripe.pages(p, pos, dst, false); err != nil {
				return err
			}
			pos += int64(len(p))
		}
		if r := stripe.record(off, stop-off); r != (recordV3{}) {
			h.Write(r[:])
		}
		off = stop
	}
	if hex.EncodeToString(h.Sum(nil)) != root {
		return errMismatchV3
	}
	return ctx.Err()
}
