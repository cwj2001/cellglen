package codeinterp

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"io"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

// KernelScript is the same source installed at image build time and on demand.
//
//go:embed kernel.py
var KernelScript string

const (
	PreinstalledKernelPath = "/usr/local/lib/cellglen/codeinterp-kernel.py"
	PreinstalledEntrypoint = "/usr/local/bin/cellglen-codeinterp-kernel"
	framePrefix            = "\x1eCELLGLEN_CI:"
	// Two 1 MiB streams (up to six JSON bytes per byte), 4 MiB of
	// representations, plus framing and a bounded traceback.
	maxFrameBytes = 18 << 20
	killTimeout   = 2 * time.Second
)

// SandboxSession is supplied by the authenticated caller, never decoded from a cell.
type SandboxSession struct {
	ID          string
	AccessToken string
	Owner       core.ExecutionOwner
	ExpiresAt   time.Time
}

type StartSpec struct {
	Sandbox  SandboxSession
	Language string
	Cwd      string
}

type Backend interface {
	// The context bounds startup, not the lifetime of the returned process.
	Start(context.Context, StartSpec) (KernelProcess, error)
}

// KernelProcess exchanges single JSON lines without their wire delimiters.
// Kill and Close must be safe during a blocked SendLine or ReadLine.
type KernelProcess interface {
	SendLine(context.Context, []byte) error
	ReadLine(context.Context) ([]byte, error)
	Kill(context.Context) error
	Close() error
}

// lineStream provides bounded backpressure all the way to the guest pipe.
type lineStream struct {
	lines chan []byte
	done  chan struct{}
}

func newLineStream() lineStream {
	return lineStream{lines: make(chan []byte), done: make(chan struct{})}
}

func (s *lineStream) scan(ctx context.Context, stdout io.Reader) {
	defer close(s.lines)
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(nil, maxFrameBytes)
	for scanner.Scan() {
		if line, ok := bytes.CutPrefix(scanner.Bytes(), []byte(framePrefix)); ok {
			select {
			case s.lines <- bytes.Clone(line):
			case <-ctx.Done():
				return
			}
		}
	}
}

func (s *lineStream) Done() <-chan struct{} { return s.done }

func (s *lineStream) ReadLine(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case line, ok := <-s.lines:
		if !ok {
			return nil, io.EOF
		}
		return line, nil
	}
}
