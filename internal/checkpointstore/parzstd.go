package checkpointstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"

	"github.com/klauspost/compress/zstd"
)

const DefaultParZstdFrameSize = 4 << 20

// ParZstdOptions controls compression of independent zstd frames.
type ParZstdOptions struct {
	Workers   int               // Zero uses GOMAXPROCS, capped at 8.
	FrameSize int               // Zero uses DefaultParZstdFrameSize.
	Level     zstd.EncoderLevel // Zero uses zstd.SpeedFastest.
}

type parZstdFrame struct {
	raw, encoded []byte
	ready        chan struct{}
}

// ParZstdWriter writes concatenated zstd frames in input order. The caller
// must serialize Write, Flush and Close, and call Close to finish the stream.
type ParZstdWriter struct {
	frameSize, bufferSize int
	current               *parZstdFrame
	submitted, closed     bool

	free, jobs, order chan *parZstdFrame
	flushed, done     chan struct{}
	wg                sync.WaitGroup
	err               error // published by closing done
}

// NewParZstdWriter starts one encoder per worker and a single ordered writer.
func NewParZstdWriter(out io.Writer, opts ParZstdOptions) (*ParZstdWriter, error) {
	if out == nil || opts.Workers < 0 || opts.FrameSize < 0 {
		return nil, fmt.Errorf("%w: invalid parallel zstd writer or size", ErrInvalid)
	}
	if opts.Workers == 0 {
		opts.Workers = min(max(1, runtime.GOMAXPROCS(0)), 8)
	}
	if opts.FrameSize == 0 {
		opts.FrameSize = DefaultParZstdFrameSize
	}
	if opts.Level == 0 {
		opts.Level = zstd.SpeedFastest
	}
	w := &ParZstdWriter{
		frameSize: opts.FrameSize,
		free:      make(chan *parZstdFrame, opts.Workers+2),
		jobs:      make(chan *parZstdFrame),
		order:     make(chan *parZstdFrame, opts.Workers),
		flushed:   make(chan struct{}),
		done:      make(chan struct{}),
	}
	// At most one frame is being filled, one is at out, and Workers are queued.
	// A buffered completion lets an encoder finish even if out has failed.
	for range cap(w.free) {
		w.free <- &parZstdFrame{ready: make(chan struct{}, 1)}
	}
	for range opts.Workers {
		enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(opts.Level),
			zstd.WithEncoderConcurrency(1), zstd.WithZeroFrames(true))
		if err != nil {
			close(w.done)
			w.wg.Wait()
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		w.bufferSize = opts.FrameSize + enc.MaxEncodedSize(opts.FrameSize)
		w.wg.Go(func() { w.encode(enc) })
	}
	w.wg.Go(func() { w.writeFrames(out) })
	return w, nil
}

func (w *ParZstdWriter) encode(enc *zstd.Encoder) {
	defer enc.Close()
	for {
		select {
		case <-w.done:
			return
		case f := <-w.jobs:
			f.encoded = enc.EncodeAll(f.raw, f.encoded[:0])
			f.ready <- struct{}{}
		}
	}
}

func (w *ParZstdWriter) writeFrames(out io.Writer) {
	defer close(w.done)
	for f := range w.order {
		if f == nil { // Flush barrier, ordered after all preceding writes.
			w.flushed <- struct{}{}
			continue
		}
		<-f.ready
		n, err := out.Write(f.encoded)
		if err == nil && n != len(f.encoded) {
			err = io.ErrShortWrite
		}
		if err != nil {
			w.err = err
			return
		}
		f.raw = f.raw[:0]
		w.free <- f
	}
}

func (w *ParZstdWriter) submit() error {
	f := w.current
	w.current = nil
	w.submitted = true
	select {
	case w.order <- f:
	case <-w.done:
		return w.err
	}
	select {
	case w.jobs <- f:
		return nil
	case <-w.done:
		return w.err
	}
}

func (w *ParZstdWriter) writable() error {
	if w.closed {
		return os.ErrClosed
	}
	select {
	case <-w.done:
		return w.err
	default:
		return nil
	}
}

func (w *ParZstdWriter) Write(p []byte) (int, error) {
	if err := w.writable(); err != nil {
		return 0, err
	}
	n := 0
	for len(p) != 0 {
		if w.current == nil {
			w.current = <-w.free
			if w.current.raw == nil {
				// One allocation per active slot, split into disjoint input and output.
				buf := make([]byte, w.bufferSize)
				w.current.raw = buf[:0:w.frameSize]
				w.current.encoded = buf[w.frameSize:w.frameSize]
			}
		}
		f := w.current
		m := min(len(p), w.frameSize-len(f.raw))
		f.raw = append(f.raw, p[:m]...)
		p = p[m:]
		n += m
		if len(f.raw) == w.frameSize {
			if err := w.submit(); err != nil {
				return n, err
			}
		}
	}
	return n, w.writable()
}

// Flush completes any partial frame and waits for all prior writes to out.
func (w *ParZstdWriter) Flush() error {
	if err := w.writable(); err != nil {
		return err
	}
	if w.current != nil {
		if err := w.submit(); err != nil {
			return err
		}
	}
	select {
	case w.order <- nil:
	case <-w.done:
		return w.err
	}
	select {
	case <-w.flushed:
		return nil
	case <-w.done:
		return w.err
	}
}

// Close finishes the stream and joins all goroutines without closing out.
func (w *ParZstdWriter) Close() error {
	if !w.closed {
		if !w.submitted && w.current == nil {
			w.current = <-w.free // Emit one empty frame for an empty stream.
		}
		if w.current != nil {
			w.submit() // Any output error is returned below after the join.
		}
		close(w.order)
		w.wg.Wait()
		w.free, w.order = nil, nil
		w.closed = true
	}
	return w.err
}

// ParZstdCompressFile writes a new private file, removing it on failure.
func ParZstdCompressFile(ctx context.Context, srcPath, dstPath string, opts ParZstdOptions) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := dst.Close(); err == nil {
			err = closeErr
		}
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			if removeErr := os.Remove(dstPath); removeErr != nil {
				err = errors.Join(err, removeErr)
			}
		}
	}()
	w, err := NewParZstdWriter(dst, opts)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, contextReader{ctx, src})
	if closeErr := w.Close(); err == nil {
		err = closeErr
	}
	return err
}
