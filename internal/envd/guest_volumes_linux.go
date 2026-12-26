// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package envd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/cwj2001/cellglen/internal/guestvolume"
	"golang.org/x/sys/unix"
)

const (
	guestVolumeCapacityTimeout = 5 * time.Second
	guestVolumeCapacityPoll    = 20 * time.Millisecond
	guestVolumeNoLinks         = unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS
	guestVolumeDirFlags        = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
)

type linuxGuestVolumes struct {
	openBlock    func(string, int, uint32) (int, error)
	ioctl        func(int, uint, int) error
	setBlockMode func(int, uint, int) error
	getBlockMode func(int, uint) (uint32, error)
	mount        func(string, string, string, uintptr, string) error
	unmount      func(string, int) error
	sync         func(int) error
	inspect      func(string, string) (guestVolumeMounts, error)
}

func newGuestVolumeControl() guestVolumeControl {
	return linuxGuestVolumes{
		openBlock:    unix.Open,
		ioctl:        unix.IoctlSetInt,
		setBlockMode: unix.IoctlSetPointerInt,
		getBlockMode: unix.IoctlGetUint32,
		mount:        unix.Mount,
		unmount:      unix.Unmount,
		sync:         syncGuestVolume,
		inspect:      readGuestVolumeMounts,
	}
}

type guestVolumeDevice struct {
	fd, sysFD int
	number    string
}

func openGuestVolumeDevice(devicePath string) (guestVolumeDevice, error) {
	var dev guestVolumeDevice
	fd, err := unix.Openat2(unix.AT_FDCWD, devicePath, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: guestVolumeNoLinks,
	})
	if err != nil {
		return dev, err
	}
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err == nil && st.Mode&unix.S_IFMT != unix.S_IFBLK {
		err = errors.New("guest volume device is not a block device")
	}
	if err != nil {
		unix.Close(fd)
		return dev, err
	}

	// /sys/block entries are kernel symlinks into /sys/devices. Follow
	// those links only beneath sysfs, never links on the /dev side.
	sysRoot, err := unix.Open("/sys", guestVolumeDirFlags, 0)
	if err != nil {
		unix.Close(fd)
		return dev, err
	}
	sysFD, err := unix.Openat2(sysRoot, "block/"+path.Base(devicePath), &unix.OpenHow{
		Flags:   guestVolumeDirFlags &^ unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS,
	})
	unix.Close(sysRoot)
	if err == nil {
		var sys unix.Statfs_t
		if err = unix.Fstatfs(sysFD, &sys); err == nil && sys.Type != unix.SYSFS_MAGIC {
			err = errors.New("guest volume device attributes are not on sysfs")
		}
		if err == nil {
			var number string
			number, err = readGuestVolumeAttribute(sysFD, "dev")
			if err == nil {
				expected := fmt.Sprintf("%d:%d", unix.Major(uint64(st.Rdev)), unix.Minor(uint64(st.Rdev)))
				if number == expected {
					return guestVolumeDevice{fd: fd, sysFD: sysFD, number: number}, nil
				}
				err = errors.New("guest volume block device number does not match sysfs")
			}
		}
		unix.Close(sysFD)
	}
	unix.Close(fd)
	return dev, err
}

func (dev guestVolumeDevice) close() {
	unix.Close(dev.fd)
	unix.Close(dev.sysFD)
}

func readGuestVolumeAttribute(sysFD int, name string) (string, error) {
	fd, err := unix.Openat2(sysFD, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | guestVolumeNoLinks,
	})
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	var buf [64]byte
	n, err := unix.Read(fd, buf[:])
	if err != nil {
		return "", err
	}
	if n == len(buf) {
		return "", errors.New("guest volume device attribute too long")
	}
	return strings.TrimSpace(string(buf[:n])), nil
}

func waitGuestVolumeDevice(ctx context.Context, device string) (guestVolumeDevice, error) {
	for ctx.Err() == nil {
		dev, err := openGuestVolumeDevice(device)
		if !errors.Is(err, unix.ENOENT) {
			return dev, err
		}
		if err := waitGuestVolumePoll(ctx); err != nil {
			return guestVolumeDevice{}, err
		}
	}
	return guestVolumeDevice{}, ctx.Err()
}

func (dev guestVolumeDevice) waitCapacity(ctx context.Context, sizeBytes int64) error {
	want := sizeBytes / 512 // sysfs capacity is in 512-byte sectors.
	for ctx.Err() == nil {
		if raw, err := readGuestVolumeAttribute(dev.sysFD, "size"); err == nil {
			size, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				return fmt.Errorf("invalid guest volume capacity: %w", err)
			}
			if want == 0 && size > 1 || want > 0 && size == want {
				return nil
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return err
		}
		if err := waitGuestVolumePoll(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func waitGuestVolumePoll(ctx context.Context) error {
	timer := time.NewTimer(guestVolumeCapacityPoll)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type pinnedGuestVolumeTarget struct {
	parent, target int
	leaf           string
}

func pinGuestVolumeTarget(root, path string, create bool) (pinnedGuestVolumeTarget, error) {
	fd, err := unix.Open(root, guestVolumeDirFlags, 0)
	if err != nil {
		return pinnedGuestVolumeTarget{}, err
	}
	how := unix.OpenHow{
		Flags: guestVolumeDirFlags, Resolve: unix.RESOLVE_BENEATH | guestVolumeNoLinks,
	}
	remaining := path[1:]
	for {
		component, rest, more := strings.Cut(remaining, "/")
		next, err := unix.Openat2(fd, component, &how)
		if create && errors.Is(err, unix.ENOENT) {
			if err = unix.Mkdirat(fd, component, 0755); err == nil || errors.Is(err, unix.EEXIST) {
				next, err = unix.Openat2(fd, component, &how)
			}
		}
		if err == nil && !more {
			return pinnedGuestVolumeTarget{parent: fd, target: next, leaf: component}, nil
		}
		unix.Close(fd)
		if err != nil {
			return pinnedGuestVolumeTarget{}, err
		}
		fd, remaining = next, rest
	}
}

func (p *pinnedGuestVolumeTarget) closeTarget() {
	if p.target >= 0 {
		unix.Close(p.target)
		p.target = -1
	}
}

func (p *pinnedGuestVolumeTarget) close() {
	p.closeTarget()
	unix.Close(p.parent)
}

func guestVolumeMountID(fd int) (uint64, error) {
	var st unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &st); err != nil {
		return 0, err
	}
	if st.Mask&unix.STATX_MNT_ID == 0 {
		return 0, errors.ErrUnsupported
	}
	return st.Mnt_id, nil
}

func (p pinnedGuestVolumeTarget) checkUnoccupied() error {
	parent, err := guestVolumeMountID(p.parent)
	if err != nil {
		return err
	}
	target, err := guestVolumeMountID(p.target)
	if err != nil {
		return err
	}
	if parent != target {
		return errGuestVolumeBusy
	}
	return nil
}

type guestVolumeMounts struct {
	targetCount, deviceCount int
	hasSubmount              bool
	matchingMountID          uint64
	readOnly, writable       bool
}

func readGuestVolumeMounts(target, device string) (guestVolumeMounts, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return guestVolumeMounts{}, err
	}
	defer f.Close()
	return parseGuestVolumeMounts(f, target, device)
}

func parseGuestVolumeMounts(r io.Reader, target, device string) (guestVolumeMounts, error) {
	var mounts guestVolumeMounts
	// Allowed mount paths contain none of mountinfo's escaped characters.
	submountPrefix := target + "/"
	s := bufio.NewScanner(r)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 10 {
			return mounts, errors.New("invalid guest mountinfo record")
		}
		sameDevice := fields[2] == device
		if sameDevice {
			mounts.deviceCount++
		}
		if fields[4] != target {
			if target != "" && strings.HasPrefix(fields[4], submountPrefix) {
				mounts.hasSubmount = true
			}
			continue
		}
		mounts.targetCount++
		if !sameDevice || fields[3] != "/" {
			continue
		}
		sep := slices.Index(fields[6:], "-")
		if sep < 0 || len(fields) != sep+10 {
			return mounts, errors.New("invalid guest mountinfo separator")
		}
		if fields[sep+7] != "ext4" {
			continue
		}
		id, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || id == 0 {
			return mounts, errors.New("invalid guest mount ID")
		}
		mounts.matchingMountID = id
		mountMode, _, _ := strings.Cut(fields[5], ",")
		superMode, _, _ := strings.Cut(fields[sep+9], ",")
		mounts.readOnly = mountMode == "ro" && superMode == "ro"
		mounts.writable = mountMode == "rw" && superMode == "rw"
	}
	return mounts, s.Err()
}

func (m guestVolumeMounts) verifyTarget(fd int) error {
	if m.targetCount != 1 || m.deviceCount != 1 || m.matchingMountID == 0 {
		return errGuestVolumeBusy
	}
	id, err := guestVolumeMountID(fd)
	if err != nil {
		return err
	}
	if id != m.matchingMountID {
		return errGuestVolumeBusy
	}
	return nil
}

func guestVolumeBusyError(err error) error {
	if errors.Is(err, unix.EBUSY) {
		return errors.Join(errGuestVolumeBusy, err)
	}
	return err
}

// Linux block-device mounts claim the device, including mounts in other
// namespaces. Keep an exclusive claim through the cache flush so a detached
// path, an alias, or a lazy unmount alone cannot certify the backing is idle.
func (v linuxGuestVolumes) flushIdleDevice(dev guestVolumeDevice, setReadOnly *bool) error {
	fd, err := v.openBlock(fdPath(dev.fd), unix.O_RDONLY|unix.O_EXCL|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("claim guest volume device: %w", guestVolumeBusyError(err))
	}
	defer unix.Close(fd)
	mounts, err := v.inspect("", dev.number)
	if err != nil {
		return err
	}
	if mounts.deviceCount != 0 {
		return errGuestVolumeBusy
	}
	if err := v.ioctl(fd, unix.BLKFLSBUF, 0); err != nil {
		return fmt.Errorf("flush guest volume device: %w", guestVolumeBusyError(err))
	}
	if setReadOnly == nil {
		return nil
	}
	mode := 0
	if *setReadOnly {
		mode = 1
	}
	if err := v.setBlockMode(fd, unix.BLKROSET, mode); err != nil {
		return fmt.Errorf("set guest volume device mode: %w", err)
	}
	return nil
}

func (v linuxGuestVolumes) mountVolume(ctx context.Context, req guestvolume.Request) error {
	waitCtx, cancel := context.WithTimeout(ctx, guestVolumeCapacityTimeout)
	defer cancel()
	dev, err := waitGuestVolumeDevice(waitCtx, req.Device)
	if err != nil {
		return fmt.Errorf("open guest volume device: %w", err)
	}
	defer dev.close()
	return v.mountGuestVolumeDevice(ctx, waitCtx, "/", req, dev)
}

func (v linuxGuestVolumes) mountGuestVolumeDevice(ctx, waitCtx context.Context, root string, req guestvolume.Request, dev guestVolumeDevice) (result error) {
	defer func() {
		if result != nil && !req.RequireExisting {
			if err := v.flushIdleDevice(dev, nil); err == nil {
				result = errors.Join(errGuestVolumeSafeRollback, result)
			} else {
				result = errors.Join(result, fmt.Errorf("guest rollback not proven: %w", err))
			}
		}
	}()
	if err := dev.waitCapacity(waitCtx, req.SizeBytes); err != nil {
		return fmt.Errorf("wait for guest volume capacity: %w", err)
	}

	p, err := pinGuestVolumeTarget(root, req.MountPath, !req.RequireExisting)
	if err != nil {
		if req.RequireExisting && (errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP)) {
			return errGuestVolumeBusy
		}
		return fmt.Errorf("open guest volume target: %w", err)
	}
	defer p.close()
	mounts, err := v.inspect(req.MountPath, dev.number)
	if err != nil {
		return err
	}
	if req.RequireExisting {
		if mounts.hasSubmount {
			return errGuestVolumeBusy
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// In strict mode a missing or conflicting mount is terminal. Never
		// fall through to mount, change block mode, or attempt rollback.
		return v.verifyGuestVolumeMode(dev, p.target, mounts, req.ReadOnly)
	}
	if mounts.targetCount != 0 || mounts.deviceCount != 0 {
		if req.ResumeExisting {
			return v.verifyGuestVolumeMode(dev, p.target, mounts, req.ReadOnly)
		}
		return errGuestVolumeBusy
	}
	if mounts.hasSubmount {
		return errGuestVolumeBusy
	}
	if err := p.checkUnoccupied(); err != nil {
		return err
	}
	if err := v.flushIdleDevice(dev, &req.ReadOnly); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var flags uintptr
	if req.ReadOnly {
		flags = unix.MS_RDONLY
	}
	if err := v.mount(fdPath(dev.fd), fdPath(p.target), "ext4", flags, ""); err != nil {
		return fmt.Errorf("mount guest volume: %w", err)
	}

	// A rename or mount racing the pinned target must never turn a mount
	// at an unexpected location into success or into a safe rollback.
	visible, err := pinGuestVolumeTarget(root, req.MountPath, false)
	if err != nil {
		return fmt.Errorf("reopen mounted guest volume: %w", err)
	}
	defer visible.close()
	mounts, err = v.inspect(req.MountPath, dev.number)
	if err != nil {
		return err
	}
	return v.verifyGuestVolumeMode(dev, visible.target, mounts, req.ReadOnly)
}

func (v linuxGuestVolumes) verifyGuestVolumeMode(dev guestVolumeDevice, target int, mounts guestVolumeMounts, readOnly bool) error {
	if err := mounts.verifyTarget(target); err != nil {
		return err
	}
	if readOnly && !mounts.readOnly || !readOnly && !mounts.writable {
		return fmt.Errorf("%w: guest volume mount mode does not match request", errGuestVolumeBusy)
	}
	fd, err := v.openBlock(fdPath(dev.fd), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	mode, err := v.getBlockMode(fd, unix.BLKROGET)
	if err != nil {
		return err
	}
	if (mode != 0) != readOnly {
		return fmt.Errorf("%w: guest volume block mode does not match request", errGuestVolumeBusy)
	}
	return nil
}

func (v linuxGuestVolumes) quiesceVolume(ctx context.Context, req guestvolume.Request, unmount bool) error {
	dev, err := openGuestVolumeDevice(req.Device)
	if err != nil {
		return fmt.Errorf("open guest volume device: %w", err)
	}
	defer dev.close()
	return v.quiesceGuestVolumeDevice(ctx, "/", req, dev, unmount)
}

func (v linuxGuestVolumes) quiesceGuestVolumeDevice(ctx context.Context, root string, req guestvolume.Request, dev guestVolumeDevice, unmount bool) error {
	p, err := pinGuestVolumeTarget(root, req.MountPath, false)
	present := err == nil
	if present {
		defer p.close()
	} else if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("open guest volume target: %w", err)
	}
	mounts, err := v.inspect(req.MountPath, dev.number)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if mounts.targetCount == 0 && mounts.deviceCount == 0 {
		if present {
			if err := p.checkUnoccupied(); err != nil {
				return err
			}
		}
		return v.flushIdleDevice(dev, nil)
	}
	if !present {
		return errGuestVolumeBusy
	}
	if err := mounts.verifyTarget(p.target); err != nil {
		return err
	}
	if mounts.writable {
		if err := v.sync(p.target); err != nil {
			return err
		}
	}
	if !unmount {
		return nil
	}
	return v.unmountGuestVolumeTarget(dev, &p)
}

func (v linuxGuestVolumes) unmountGuestVolumeTarget(dev guestVolumeDevice, p *pinnedGuestVolumeTarget) error {
	// Holding the mounted tree open would itself make a non-lazy unmount
	// busy. Keep only the parent pinned and forbid following the final name.
	p.closeTarget()
	if err := v.unmount(fdPath(p.parent)+"/"+p.leaf, unix.UMOUNT_NOFOLLOW); err != nil {
		return fmt.Errorf("unmount guest volume: %w", guestVolumeBusyError(err))
	}
	return v.flushIdleDevice(dev, nil)
}

func syncGuestVolume(target int) error {
	fd, err := unix.Openat(target, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Syncfs(fd); err != nil {
		return err
	}
	// Discarding free extents is an optimization, unlike flushing writes.
	const fitrim = 0xc0185879        // _IOWR('X', 121, struct fstrim_range)
	r := [3]uint64{0, ^uint64(0), 0} // start, length, minimum extent
	_, _, _ = unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fitrim, uintptr(unsafe.Pointer(&r)))
	return nil
}
