package checkpointstore

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"

	"github.com/klauspost/compress/zstd"
)

func TestParZstdOptionsValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  io.Writer
		opts ParZstdOptions
	}{
		{"nil writer", nil, ParZstdOptions{}},
		{"negative workers", io.Discard, ParZstdOptions{Workers: -1}},
		{"negative frame size", io.Discard, ParZstdOptions{FrameSize: -1}},
		{"invalid level", io.Discard, ParZstdOptions{Level: zstd.EncoderLevel(99)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if w, err := NewParZstdWriter(tc.out, tc.opts); w != nil || !errors.Is(err, ErrInvalid) {
				t.Fatalf("NewParZstdWriter = (%p, %v), want (nil, ErrInvalid)", w, err)
			}
		})
	}
}

func newParZstdTestWriter(t testing.TB, out io.Writer, opts ParZstdOptions) *ParZstdWriter {
	t.Helper()
	w, err := NewParZstdWriter(out, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return w
}

func writeParZstd(t testing.TB, w *ParZstdWriter, data []byte) {
	t.Helper()
	if n, err := w.Write(data); n != len(data) || err != nil {
		t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(data))
	}
}

func checkParZstdDecoded(t testing.TB, encoded, want []byte) {
	t.Helper()
	if len(encoded) == 0 {
		t.Fatal("missing zstd frame")
	}
	dec, err := zstd.NewReader(bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	var got bytes.Buffer
	got.Grow(len(want))
	if _, err := dec.WriteTo(&got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatalf("decoded content differs: got %d bytes, want %d", got.Len(), len(want))
	}
}

// Walk the small, single-block frames in the boundary cases. A magic-byte
// search could mistake bytes inside a raw block for another frame.
func checkParZstdFrames(t *testing.T, encoded []byte, count int) {
	t.Helper()
	for i := range count {
		var h zstd.Header
		if err := h.Decode(encoded); err != nil || !h.FirstBlock.OK || !h.FirstBlock.Last {
			t.Fatalf("frame %d: expected a single-block zstd frame, header=%+v, err=%v", i, h, err)
		}
		n := h.HeaderSize + 3 + h.FirstBlock.CompressedSize // three-byte block header
		if h.HasCheckSum {
			n += 4
		}
		if n > len(encoded) {
			t.Fatalf("truncated frame %d", i)
		}
		encoded = encoded[n:]
	}
	if len(encoded) != 0 {
		t.Fatalf("%d extra bytes after %d frames", len(encoded), count)
	}
}

func TestParZstdRoundTripStandardDecoder(t *testing.T) {
	const frame = 4 << 10
	const multi = 3*frame + 37
	data := parZstdPayload(frame, 4)
	opts := ParZstdOptions{Workers: 3, FrameSize: frame}
	for _, tc := range []struct {
		name                string
		size, chunk, frames int
	}{
		{"empty", 0, 1, 1},
		{"sub-frame", 83, 83, 1},
		{"exact boundary", frame, frame, 1},
		{"one byte writes", multi, 1, 4},
		{"prime writes", multi, 257, 4},
		{"multi-frame writes", multi, 2*frame + 11, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			w := newParZstdTestWriter(t, &out, opts)
			for chunk := range slices.Chunk(data[:tc.size], tc.chunk) {
				writeParZstd(t, w, chunk)
			}
			codecMust(t, w.Close())
			checkParZstdDecoded(t, out.Bytes(), data[:tc.size])
			checkParZstdFrames(t, out.Bytes(), tc.frames)
		})
	}
	t.Run("mid-stream flush", func(t *testing.T) {
		var out bytes.Buffer
		w := newParZstdTestWriter(t, &out, opts)
		const split = frame + 113
		writeParZstd(t, w, data[:split])
		codecMust(t, w.Flush())
		checkParZstdDecoded(t, out.Bytes(), data[:split])
		checkParZstdFrames(t, out.Bytes(), 2)
		writeParZstd(t, w, data[split:])
		codecMust(t, w.Close())
		checkParZstdDecoded(t, out.Bytes(), data)
		checkParZstdFrames(t, out.Bytes(), 5)
	})
}

// Number each frame and alternate partially filled records, zeros and random
// data so adjacent frames take different amounts of work to compress.
func parZstdPayload(frameSize, frames int) []byte {
	data := make([]byte, frameSize*frames)
	rng := rand.NewChaCha8([32]byte{42})
	for i := range frames {
		frame := data[i*frameSize : (i+1)*frameSize]
		switch i % 3 {
		case 0:
			for record := range slices.Chunk(frame, 64) {
				rng.Read(record[:32])
			}
		case 2:
			rng.Read(frame)
		}
		binary.LittleEndian.PutUint64(frame, uint64(i))
	}
	return data
}

func TestParZstdDeterministicOrderUnderConcurrency(t *testing.T) {
	opts := ParZstdOptions{Workers: 8, FrameSize: 64 << 10}
	data := parZstdPayload(opts.FrameSize, 72)
	var out bytes.Buffer
	w := newParZstdTestWriter(t, &out, opts)
	for frame := range slices.Chunk(data, opts.FrameSize) {
		writeParZstd(t, w, frame)
	}
	codecMust(t, w.Close())
	checkParZstdDecoded(t, out.Bytes(), data)
}

type parZstdWriteFunc func([]byte) (int, error)

func (f parZstdWriteFunc) Write(p []byte) (int, error) { return f(p) }

func checkParZstdClose(t *testing.T, w *ParZstdWriter, want error) {
	t.Helper()
	for i := range 2 {
		if err := w.Close(); !errors.Is(err, want) {
			t.Fatalf("Close #%d = %v, want %v", i+1, err, want)
		}
	}
	if n, err := w.Write([]byte("late")); n != 0 || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Write after Close = (%d, %v)", n, err)
	}
	if err := w.Flush(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Flush after Close = %v", err)
	}
}

func TestParZstdBoundedMemoryAndErrorHandling(t *testing.T) {
	opts := ParZstdOptions{Workers: 2, FrameSize: 4 << 10}
	const frames = 96
	data := parZstdPayload(opts.FrameSize, frames)
	t.Run("buffer reuse", func(t *testing.T) {
		var out bytes.Buffer
		w := newParZstdTestWriter(t, &out, opts)
		// AllocsPerRun warms up the encoders and output buffer before measuring.
		allocs := testing.AllocsPerRun(8, func() {
			out.Reset()
			writeParZstd(t, w, data)
			codecMust(t, w.Flush())
		})
		if allocs >= frames {
			t.Errorf("%.0f allocations for %d frames after warmup: expected buffer reuse", allocs, frames)
		}
		checkParZstdClose(t, w, nil)
		checkParZstdDecoded(t, out.Bytes(), data)
	})
	t.Run("blocked output bounds input", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			out := parZstdWriteFunc(func(p []byte) (int, error) {
				<-release
				return len(p), nil
			})
			w := newParZstdTestWriter(t, out, opts)
			accepted := 0
			done := make(chan error, 1)
			go func() {
				for frame := range slices.Chunk(data, opts.FrameSize) {
					if _, err := w.Write(frame); err != nil {
						done <- err
						return
					}
					accepted++
				}
				done <- w.Close()
			}()
			synctest.Wait()
			blockedAt := accepted
			close(release)
			codecMust(t, <-done)
			if blockedAt > opts.Workers+2 || accepted != frames {
				t.Fatalf("accepted %d frames while blocked, %d after release", blockedAt, accepted)
			}
		})
	})
	writeErr := errors.New("output failed")
	for _, tc := range []struct {
		name string
		out  parZstdWriteFunc
		want error
	}{
		{"failure", func([]byte) (int, error) { return 0, writeErr }, writeErr},
		{"short write", func(p []byte) (int, error) { return len(p) - 1, nil }, io.ErrShortWrite},
	} {
		for _, op := range []string{"Write", "Flush", "Close"} {
			t.Run(tc.name+"/"+op, func(t *testing.T) {
				// The bubble must drain all workers, even when output fails with jobs in flight.
				synctest.Test(t, func(t *testing.T) {
					w := newParZstdTestWriter(t, tc.out, opts)
					if op == "Write" {
						if n, err := w.Write(data); n >= len(data) || !errors.Is(err, tc.want) {
							t.Fatalf("Write = (%d, %v), want partial write and %v", n, err, tc.want)
						}
					} else {
						writeParZstd(t, w, data[:17]) // First output occurs at Flush or Close.
					}
					if op != "Close" {
						if err := w.Flush(); !errors.Is(err, tc.want) {
							t.Fatalf("Flush = %v, want %v", err, tc.want)
						}
						if n, err := w.Write(data); n != 0 || !errors.Is(err, tc.want) {
							t.Fatalf("Write after failure = (%d, %v), want (0, %v)", n, err, tc.want)
						}
					}
					checkParZstdClose(t, w, tc.want)
				})
			})
		}
	}
}

// Cancel at a context check after output has reached disk, without racing a timer.
type parZstdCancelOnOutput struct {
	context.Context
	cancel context.CancelFunc
	path   string
}

func (c parZstdCancelOnOutput) Err() error {
	if info, err := os.Stat(c.path); err == nil && info.Size() > 0 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestParZstdCompressFile(t *testing.T) {
	opts := ParZstdOptions{Workers: 2, FrameSize: 4 << 10}
	data := parZstdPayload(opts.FrameSize, 32)
	for _, tc := range []struct {
		name string
		data []byte
	}{{"round trip", data}, {"empty", nil}} {
		t.Run(tc.name, func(t *testing.T) {
			src := privateArchive(t, tc.data)
			dst := src + ".zst"
			codecMust(t, ParZstdCompressFile(t.Context(), src, dst, opts))
			encoded, err := os.ReadFile(dst)
			codecMust(t, err)
			checkParZstdDecoded(t, encoded, tc.data)
		})
	}
	src := privateArchive(t, data)
	t.Run("existing destination", func(t *testing.T) {
		prior := []byte("keep this file")
		dst := privateArchive(t, prior)
		if err := ParZstdCompressFile(t.Context(), src, dst, opts); !errors.Is(err, os.ErrExist) {
			t.Fatalf("destination collision: %v", err)
		}
		codecCheckFile(t, dst, prior, 0600)
	})
	t.Run("canceled with partial output", func(t *testing.T) {
		dir := t.TempDir()
		dst := filepath.Join(dir, "partial.zst")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if err := ParZstdCompressFile(parZstdCancelOnOutput{ctx, cancel, dst}, src, dst, opts); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel during compression: %v", err)
		}
		codecCheckOnly(t, dir, "")
	})
	t.Run("read error", func(t *testing.T) {
		// A directory opens successfully, but reading it as a file fails after destination creation.
		srcDir, dstDir := t.TempDir(), t.TempDir()
		err := ParZstdCompressFile(t.Context(), srcDir, filepath.Join(dstDir, "partial.zst"), opts)
		var pe *os.PathError
		if !errors.As(err, &pe) || pe.Op != "read" || pe.Path != srcDir {
			t.Fatalf("expected source read error, got %v", err)
		}
		codecCheckOnly(t, dstDir, "")
	})
}

const parZstdScalingFrameSize = 128 << 10

func TestParZstdMultiWorkerScaling(t *testing.T) {
	data := parZstdPayload(parZstdScalingFrameSize, 48)
	for _, workers := range []int{1, 2, 4, 8} {
		t.Run(fmt.Sprintf("workers=%d", workers), func(t *testing.T) {
			var out bytes.Buffer
			w := newParZstdTestWriter(t, &out, ParZstdOptions{Workers: workers, FrameSize: parZstdScalingFrameSize})
			writeParZstd(t, w, data)
			codecMust(t, w.Close())
			checkParZstdDecoded(t, out.Bytes(), data)
		})
	}
}

func BenchmarkParZstdWorkers(b *testing.B) {
	data := parZstdPayload(parZstdScalingFrameSize, 48)
	for _, workers := range []int{1, 2, 4, 8} {
		b.Run(fmt.Sprintf("workers=%d", workers), func(b *testing.B) {
			var out bytes.Buffer
			w := newParZstdTestWriter(b, &out, ParZstdOptions{Workers: workers, FrameSize: parZstdScalingFrameSize})
			compress := func() {
				out.Reset()
				writeParZstd(b, w, data)
				if err := w.Flush(); err != nil {
					b.Fatal(err)
				}
			}
			compress() // Warm up all encoders and the reusable output buffer outside the timer.
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				compress()
			}
			if err := w.Close(); err != nil {
				b.Fatal(err)
			}
			checkParZstdDecoded(b, out.Bytes(), data)
		})
	}
}
