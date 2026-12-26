// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package guestinit

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
	"golang.org/x/sys/unix"
)

const (
	guestHostname    = "cellglen"
	storageStageName = "platform-storage"
)

// Boot prepares an OCI root filesystem as root PID 1. If the legacy init
// script has already prepared the guest, Boot leaves its live state alone.
func Boot() error {
	if os.Getpid() != 1 {
		return errors.New("guest boot requires PID 1")
	}
	if os.Geteuid() != 0 {
		return errors.New("guest boot requires root")
	}

	root, err := openBootDir(unix.AT_FDCWD, "/")
	if err != nil {
		return fmt.Errorf("open guest root: %w", err)
	}
	defer unix.Close(root)
	if err := checkBootParent(root, 0); err != nil {
		return fmt.Errorf("guest root: %w", err)
	}
	allMounted := true
	for _, mount := range guestMounts {
		present, err := mount.ensure(root)
		if err != nil {
			return fmt.Errorf("guest mount /%s: %w", mount.rel, err)
		}
		allMounted = allMounted && present
	}

	run, err := openBootDir(root, "run")
	if err != nil {
		return fmt.Errorf("open /run: %w", err)
	}
	defer unix.Close(run)
	owner := bootOwner{0, 0}
	if err := owner.checkDirectory(run, 0o755); err != nil {
		return fmt.Errorf("/run: %w", err)
	}
	staged, err := owner.storageStageExists(run)
	if err != nil {
		return fmt.Errorf("/run/%s: %w", storageStageName, err)
	}
	if allMounted && staged {
		return nil
	}

	proc, err := openBootDir(root, "proc")
	if err != nil {
		return fmt.Errorf("open /proc: %w", err)
	}
	defer unix.Close(proc)
	if err := reportGuestFUSE(root, proc); err != nil {
		return fmt.Errorf("verify guest FUSE: %w", err)
	}
	if err := owner.setupBootFiles(root); err != nil {
		return err
	}
	if err := unix.Sethostname([]byte(guestHostname)); err != nil {
		return fmt.Errorf("set guest hostname: %w", err)
	}
	if err := setupBootNetwork(proc); err != nil {
		return err
	}
	// Publish the stage last: the mounts alone do not mean boot completed.
	if !staged {
		if err := owner.createStorageStage(run); err != nil {
			return fmt.Errorf("create /run/%s: %w", storageStageName, err)
		}
	}
	return nil
}

type bootMount struct {
	rel, fs, options string
	magic            uint32
	flags            uintptr
	shared           bool // permits sticky world-writable tmp and shm mountpoints
}

// Mount parents before any children whose paths traverse them.
var guestMounts = [...]bootMount{
	{rel: "proc", fs: "proc", magic: unix.PROC_SUPER_MAGIC},
	{rel: "sys", fs: "sysfs", magic: unix.SYSFS_MAGIC},
	{rel: "dev", fs: "devtmpfs", magic: unix.TMPFS_MAGIC},
	{rel: "dev/pts", fs: "devpts", magic: unix.DEVPTS_SUPER_MAGIC},
	{rel: "dev/shm", fs: "tmpfs", magic: unix.TMPFS_MAGIC, options: "mode=1777", flags: unix.MS_NOSUID | unix.MS_NODEV, shared: true},
	{rel: "tmp", fs: "tmpfs", magic: unix.TMPFS_MAGIC, options: "mode=1777", shared: true},
	{rel: "run", fs: "tmpfs", magic: unix.TMPFS_MAGIC, options: "mode=755,uid=0,gid=0"},
	{rel: "sys/fs/cgroup", fs: "cgroup2", magic: unix.CGROUP2_SUPER_MAGIC},
}

func (m bootMount) ensure(root int) (alreadyMounted bool, err error) {
	parent := root
	dir, leaf := path.Split(m.rel)
	if dir != "" {
		parent, err = unix.Openat2(root, strings.TrimSuffix(dir, "/"), &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if err != nil {
			return false, err
		}
		defer unix.Close(parent)
		if err := checkBootParent(parent, 0); err != nil {
			return false, err
		}
	}
	target, err := makeBootDir(parent, leaf, 0o755)
	if err != nil {
		return false, err
	}
	defer unix.Close(target)
	var st unix.Stat_t
	if err := unix.Fstat(target, &st); err != nil {
		return false, err
	}
	if st.Uid != 0 || !m.shared && st.Mode&0o022 != 0 {
		return false, errors.New("unsafe mountpoint permissions")
	}
	parentID, err := bootMountID(parent)
	if err != nil {
		return false, err
	}
	targetID, err := bootMountID(target)
	if err != nil {
		return false, err
	}
	if targetID != parentID {
		var fs unix.Statfs_t
		if err := unix.Fstatfs(target, &fs); err != nil {
			return false, err
		}
		magic := uint32(fs.Type)
		// devtmpfs can be backed by tmpfs (usual) or ramfs.
		if magic != m.magic && !(m.fs == "devtmpfs" && magic == unix.RAMFS_MAGIC) {
			return false, fmt.Errorf("unexpected filesystem type %#x; want %s", magic, m.fs)
		}
		if m.shared && st.Mode&0o7777 != 0o1777 {
			return false, errors.New("expected sticky world-writable mountpoint")
		}
		return true, nil
	}
	mountPath := bootFDPath(target)
	if m.rel == "proc" {
		// Until procfs is mounted, fd paths do not exist. The leaf was opened
		// without following links, under the verified root-only parent.
		mountPath = "/proc"
	}
	return false, unix.Mount(m.fs, mountPath, m.fs, m.flags, m.options)
}

func bootMountID(fd int) (uint64, error) {
	var st unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &st); err != nil {
		return 0, err
	}
	if st.Mask&unix.STATX_MNT_ID == 0 {
		return 0, errors.New("mount identity unavailable")
	}
	return st.Mnt_id, nil
}

func bootFDPath(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }

func openBootDir(parent int, name string) (int, error) {
	return unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

func makeBootDir(parent int, name string, mode uint32) (int, error) {
	fd, err := openBootDir(parent, name)
	if !errors.Is(err, unix.ENOENT) {
		return fd, err
	}
	if err := unix.Mkdirat(parent, name, mode); err != nil && !errors.Is(err, unix.EEXIST) {
		return -1, err
	}
	return openBootDir(parent, name)
}

func checkBootParent(fd int, uid uint32) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Uid != uid || st.Mode&0o022 != 0 {
		return errors.New("directory is not exclusively writable by its owner")
	}
	return nil
}

type bootOwner struct{ uid, gid uint32 }

func (o bootOwner) checkDirectory(fd int, mode uint32) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Uid != o.uid || st.Gid != o.gid || st.Mode != unix.S_IFDIR|mode {
		return fmt.Errorf("expected directory owned by %d:%d with mode %04o", o.uid, o.gid, mode)
	}
	return nil
}

func (o bootOwner) setDirectory(fd int, mode uint32) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Uid != o.uid || st.Gid != o.gid {
		if err := unix.Fchown(fd, int(o.uid), int(o.gid)); err != nil {
			return err
		}
	}
	if st.Mode != unix.S_IFDIR|mode {
		return unix.Fchmod(fd, mode)
	}
	return nil
}

func (o bootOwner) storageStageExists(run int) (bool, error) {
	fd, err := openBootDir(run, storageStageName)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	return true, o.checkDirectory(fd, 0o700)
}

func (o bootOwner) createStorageStage(run int) error {
	fd, err := makeBootDir(run, storageStageName, 0o700)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return o.setDirectory(fd, 0o700)
}

func (o bootOwner) setupBootFiles(root int) error {
	etc, err := makeBootDir(root, "etc", 0o755)
	if err != nil {
		return fmt.Errorf("open /etc: %w", err)
	}
	defer unix.Close(etc)
	if err := checkBootParent(etc, o.uid); err != nil {
		return fmt.Errorf("/etc: %w", err)
	}
	if err := o.setDirectory(etc, 0o755); err != nil {
		return fmt.Errorf("set /etc permissions: %w", err)
	}
	dataset, err := makeBootDir(root, "dataset", 0o755)
	if err != nil {
		return fmt.Errorf("open /dataset: %w", err)
	}
	defer unix.Close(dataset)
	if err := o.setDirectory(dataset, 0o755); err != nil {
		return fmt.Errorf("set /dataset permissions: %w", err)
	}
	for _, file := range [...]struct{ name, content string }{
		{"hostname", guestHostname + "\n"},
		{"resolv.conf", "options timeout:1 attempts:1 ndots:1\nnameserver 127.0.0.1\n"},
		{"hosts", "127.0.0.1 localhost\n::1 localhost\n" + guestGateway4 + " " + core.HostAlias + "\n"},
	} {
		if err := o.replaceBootFile(etc, file.name, file.content); err != nil {
			return fmt.Errorf("install /etc/%s: %w", file.name, err)
		}
	}
	return nil
}

// Publish a new inode in the pinned directory without ever opening the old
// entry, which may be a symlink, hard link or special file from an OCI layer.
func (o bootOwner) replaceBootFile(dir int, name, content string) error {
	tmp, err := os.CreateTemp(bootFDPath(dir), ".cellglen-")
	if err != nil {
		return err
	}
	leaf := path.Base(tmp.Name())
	if _, err = tmp.WriteString(content); err == nil {
		err = tmp.Chown(int(o.uid), int(o.gid))
	}
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = unix.Renameat(dir, leaf, dir, name)
	}
	if err != nil {
		_ = unix.Unlinkat(dir, leaf, 0)
	}
	return err
}

func reportGuestFUSE(root, proc int) error {
	fd, err := unix.Openat(proc, "filesystems", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "/proc/filesystems")
	defer file.Close()
	scan := bufio.NewScanner(file)
	for scan.Scan() {
		line := scan.Text()
		if strings.TrimSpace(strings.TrimPrefix(line, "nodev\t")) == "fuse" {
			// The template builder checks serial.log for verified FUSE support.
			// Open the Firecracker console directly: stdio may not have been
			// assigned a console if devtmpfs was mounted by Boot itself.
			return writeBootConsole(root, line+"\n")
		}
	}
	if err := scan.Err(); err != nil {
		return err
	}
	return errors.New("kernel lacks FUSE support")
}

func writeBootConsole(root int, line string) error {
	dev, err := openBootDir(root, "dev")
	if err != nil {
		return err
	}
	defer unix.Close(dev)
	const name = "ttyS0"
	var st unix.Stat_t
	if err := unix.Fstatat(dev, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR || st.Rdev != unix.Mkdev(4, 64) {
		return errors.New("unexpected /dev/ttyS0 device")
	}
	fd, err := unix.Openat(dev, name, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOCTTY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "/dev/ttyS0")
	_, err = file.WriteString(line)
	return errors.Join(err, file.Close())
}
