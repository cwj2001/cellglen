package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"syscall"

	"github.com/cwj2001/cellglen/internal/envd"
	"golang.org/x/sys/unix"
)

type shellTerminal struct {
	raw      syscall.RawConn
	original unix.Termios
}

func inspectShellTerminal(file *os.File) (*shellTerminal, error) {
	raw, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	var original *unix.Termios
	if e := raw.Control(func(fd uintptr) {
		original, err = unix.IoctlGetTermios(int(fd), unix.TCGETS)
	}); e != nil {
		return nil, e
	}
	if errors.Is(err, unix.ENOTTY) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &shellTerminal{raw: raw, original: *original}, nil
}

func (t *shellTerminal) size() envd.PTYSize {
	var result envd.PTYSize
	_ = t.raw.Control(func(fd uintptr) {
		if w, err := unix.IoctlGetWinsize(int(fd), unix.TIOCGWINSZ); err == nil {
			result = envd.PTYSize{Cols: uint32(w.Col), Rows: uint32(w.Row)}
		}
	})
	return result
}

func (t *shellTerminal) makeRaw() error {
	state := t.original
	state.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	state.Oflag &^= unix.OPOST
	state.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	state.Cflag &^= unix.CSIZE | unix.PARENB
	state.Cflag |= unix.CS8
	state.Cc[unix.VMIN], state.Cc[unix.VTIME] = 1, 0
	return t.set(&state)
}

func (t *shellTerminal) restore() error { return t.set(&t.original) }

func (t *shellTerminal) set(state *unix.Termios) error {
	var err error
	if e := t.raw.Control(func(fd uintptr) {
		err = unix.IoctlSetTermios(int(fd), unix.TCSETS, state)
	}); e != nil {
		return e
	}
	return err
}

// Poll stdin and a cancellation pipe together. Never close or set O_NONBLOCK
// on the caller's stdin, and never wait for a keystroke to exit the pump.
func pumpShellFileInput(ctx context.Context, file *os.File, send func([]byte) error) error {
	raw, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var done [2]int
	if err := unix.Pipe2(done[:], unix.O_CLOEXEC); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = unix.Close(done[1]) })
	defer func() {
		if stop() {
			_ = unix.Close(done[1])
		}
		_ = unix.Close(done[0])
	}()

	fds := [2]unix.PollFd{{Events: unix.POLLIN}, {Fd: int32(done[0]), Events: unix.POLLIN}}
	return forwardShellInput(ctx, func(p []byte) (n int, err error) {
		if e := raw.Control(func(fd uintptr) {
			fds[0].Fd = int32(fd)
			for {
				_, err = unix.Poll(fds[:], -1)
				if err == unix.EINTR {
					continue
				}
				if err != nil {
					return
				}
				if ctx.Err() != nil {
					err = ctx.Err()
					return
				}
				n, err = unix.Read(int(fd), p)
				if err != unix.EINTR && err != unix.EAGAIN {
					return
				}
			}
		}); e != nil {
			return 0, e
		}
		if n == 0 && err == nil {
			return 0, io.EOF
		}
		return n, err
	}, send)
}
