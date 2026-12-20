// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package envd

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

func setGuestWallClock(timestampUnixNano int64) error {
	tv := unix.NsecToTimeval(timestampUnixNano)
	err := unix.Settimeofday(&tv)
	if err == unix.EPERM || err == unix.ENOSYS {
		return nil
	}
	return err
}

func entropyUnavailable(err error) bool {
	return err == unix.EPERM || err == unix.EACCES || err == unix.ENOENT || err == unix.ENOTTY
}

func injectGuestEntropy(seed []byte) error {
	fd, err := unix.Open("/dev/urandom", unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		if entropyUnavailable(err) {
			return nil
		}
		return err
	}
	defer unix.Close(fd)

	// A plain write mixes the seed even when the privileged ioctls are denied.
	_, writeErr := unix.Write(fd, seed)
	// Linux rand_pool_info has two native int32 fields followed by the seed.
	var pool struct {
		entropyCount int32
		bufSize      int32
		buf          [maxEntropySeedBytes]byte
	}
	pool.bufSize = int32(copy(pool.buf[:], seed))
	pool.entropyCount = pool.bufSize * 8
	_, _, addErr := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.RNDADDENTROPY, uintptr(unsafe.Pointer(&pool)))
	wipeBytes(pool.buf[:])
	reseedErr := unix.IoctlSetInt(fd, unix.RNDRESEEDCRNG, 0)
	if addErr != 0 && !entropyUnavailable(addErr) {
		return addErr
	}
	if reseedErr != nil && !entropyUnavailable(reseedErr) {
		return reseedErr
	}
	if writeErr != nil && !entropyUnavailable(writeErr) {
		return writeErr
	}
	return nil
}

func guestUUIDv4() [16]byte {
	var id [16]byte
	rand.Read(id[:])
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return id
}

func writeGuestMachineID(path string) error {
	// Replace the contents, not the inode: machine-id can itself be a bind mount.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(f, "%x\n", guestUUIDv4()); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func bindGuestBootID(source, target string) error {
	_ = unix.Unmount(target, unix.MNT_DETACH)
	return unix.Mount(source, target, "", unix.MS_BIND, "")
}

func (s *Server) rotateGuestIdentity() error {
	if err := writeGuestMachineID(s.machineIDPath); err != nil && !isBestEffortSystemStoreErr(err) {
		return err
	}

	id := guestUUIDv4()
	bootID := fmt.Appendf(nil, "%x-%x-%x-%x-%x\n", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
	err := atomicWriteFile(s.bootIDStagingPath, bootID, 0o444)
	if err == nil {
		err = s.bindBootID(s.bootIDStagingPath, s.bootIDPath)
	}
	if errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
