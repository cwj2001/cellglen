// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package envd

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// One reader owns the master. HTTP shells use the store's pump, while a
// regular E2B PTY is drained directly. Both remain observable via Connect.
type processPTY struct {
	io.ReadWriteCloser
	proc *managedProcess
}

func (p processPTY) Read(buf []byte) (int, error) {
	n, err := p.ReadWriteCloser.Read(buf)
	if n > 0 {
		p.proc.broadcast(ProcessEvent{Data: &ProcessDataEvent{PTY: buf[:n]}})
	}
	return n, err
}

func openPTY(cols, rows uint32, u UserInfo) (master *os.File, slave *os.File, err error) {
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	ptmxFD, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}
	if err := unix.IoctlSetPointerInt(ptmxFD, unix.TIOCSPTLCK, 0); err != nil {
		_ = unix.Close(ptmxFD)
		return nil, nil, fmt.Errorf("unlock pts: %w", err)
	}
	ptsNum, err := unix.IoctlGetInt(ptmxFD, unix.TIOCGPTN)
	if err != nil {
		_ = unix.Close(ptmxFD)
		return nil, nil, fmt.Errorf("query pts number: %w", err)
	}
	slavePath := fmt.Sprintf("/dev/pts/%d", ptsNum)
	slaveFD, err := unix.Open(slavePath, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(ptmxFD)
		return nil, nil, fmt.Errorf("open %s: %w", slavePath, err)
	}
	if os.Geteuid() == 0 {
		_ = unix.Fchown(slaveFD, int(u.UID), int(u.GID))
		_ = unix.Fchmod(slaveFD, 0o620)
	}
	ws := &unix.Winsize{
		Row: uint16(rows),
		Col: uint16(cols),
	}
	if err := unix.IoctlSetWinsize(ptmxFD, unix.TIOCSWINSZ, ws); err != nil {
		_ = unix.Close(slaveFD)
		_ = unix.Close(ptmxFD)
		return nil, nil, fmt.Errorf("set initial PTY size: %w", err)
	}
	return os.NewFile(uintptr(ptmxFD), "/dev/ptmx"), os.NewFile(uintptr(slaveFD), slavePath), nil
}

func resizePTY(master *os.File, cols, rows uint32) error {
	if master == nil {
		return fmt.Errorf("process has no PTY")
	}
	ws := &unix.Winsize{
		Row: uint16(rows),
		Col: uint16(cols),
	}
	raw, err := master.SyscallConn()
	if err != nil {
		return err
	}
	var resizeErr error
	if err := raw.Control(func(fd uintptr) {
		resizeErr = unix.IoctlSetWinsize(int(fd), unix.TIOCSWINSZ, ws)
	}); err != nil {
		return err
	}
	return resizeErr
}
