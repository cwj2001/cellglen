// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package envd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/guestvolume"
	"github.com/cwj2001/cellglen/internal/testuserns"
	"golang.org/x/sys/unix"
)

func TestGuestVolumeTargetRejectsSymlinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "mnt"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "mnt", "link")); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/mnt/link/child", "/mnt/link"} {
		for _, create := range []bool{false, true} {
			if p, err := pinGuestVolumeTarget(root, target, create); err == nil {
				p.close()
				t.Fatalf("accepted symlink in %s (create=%t)", target, create)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "child")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("following a symlink created a child outside the root: %v", err)
	}
	p, err := pinGuestVolumeTarget(root, "/mnt/new/child", true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	if err := os.Rename(filepath.Join(root, "mnt", "new", "child"), filepath.Join(root, "mnt", "new", "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "mnt", "new", "child")); err != nil {
		t.Fatal(err)
	}
	pinned, err := os.Stat(fdPath(p.target))
	if err != nil {
		t.Fatal(err)
	}
	moved, err := os.Stat(filepath.Join(root, "mnt", "new", "moved"))
	if err != nil || !os.SameFile(pinned, moved) {
		t.Fatalf("target fd did not retain the original directory: %v", err)
	}
}

func TestGuestVolumeDeviceRejectsNonBlockAndSymlinks(t *testing.T) {
	root := t.TempDir()
	regular := filepath.Join(root, "vdb")
	if err := os.WriteFile(regular, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(regular, filepath.Join(root, "vdc")); err != nil {
		t.Fatal(err)
	}
	linkedDir := filepath.Join(t.TempDir(), "devices")
	if err := os.Symlink(root, linkedDir); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{regular, filepath.Join(root, "vdc"), filepath.Join(linkedDir, "vdb")} {
		if dev, err := openGuestVolumeDevice(path); err == nil {
			dev.close()
			t.Fatalf("accepted a non-block device: %s", path)
		}
	}
}

func testGuestVolumeDevice(t *testing.T) guestVolumeDevice {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "size"), []byte("2048\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(root, guestVolumeDirFlags, 0)
	if err != nil {
		t.Fatal(err)
	}
	sysFD, err := unix.Dup(fd)
	if err != nil {
		unix.Close(fd)
		t.Fatal(err)
	}
	dev := guestVolumeDevice{fd: fd, sysFD: sysFD, number: "252:16"}
	t.Cleanup(dev.close)
	return dev
}

func TestGuestVolumeCapacityRejectsPlaceholderAndWaitsForExactSize(t *testing.T) {
	root := t.TempDir()
	fd, err := unix.Open(root, guestVolumeDirFlags, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	dev := guestVolumeDevice{sysFD: fd}
	attr := filepath.Join(root, "size")
	if err := os.WriteFile(attr, []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*guestVolumeCapacityPoll)
	defer cancel()
	if err := dev.waitCapacity(ctx, 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("one-sector placeholder satisfied capacity wait: %v", err)
	}

	if err := os.WriteFile(attr, []byte("1024\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(t.Context(), 2*guestVolumeCapacityPoll)
	defer cancel()
	if err := dev.waitCapacity(ctx, 1048576); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wrong-sized non-placeholder satisfied exact capacity wait: %v", err)
	}
	if err := os.WriteFile(attr, []byte("2048\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := dev.waitCapacity(t.Context(), 1048576); err != nil {
		t.Fatalf("exact replacement capacity did not settle: %v", err)
	}
}

func TestGuestVolumeMountPreparesPinnedDeviceAndProvesRollback(t *testing.T) {
	for _, tc := range []struct {
		name      string
		readOnly  bool
		proofErr  error
		busyMount bool
	}{
		{name: "read-only-proven", readOnly: true},
		{name: "writable-proven"},
		{name: "exclusive-claim-busy", proofErr: unix.EBUSY},
		{name: "flush-failure", proofErr: unix.EIO},
		{name: "device-still-mounted", busyMount: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dev := testGuestVolumeDevice(t)
			req := guestvolume.Request{Device: "/dev/vdb", MountPath: "/mnt/data", SizeBytes: 1048576, ReadOnly: tc.readOnly}
			var calls []string
			attempted := false
			ops := linuxGuestVolumes{
				openBlock: func(path string, flags int, _ uint32) (int, error) {
					calls = append(calls, "claim")
					if path != fdPath(dev.fd) || flags != unix.O_RDONLY|unix.O_CLOEXEC|unix.O_EXCL {
						t.Fatalf("open-block path=%s flags=%#x", path, flags)
					}
					if attempted && tc.proofErr == unix.EBUSY {
						return -1, unix.EBUSY
					}
					return unix.Dup(dev.fd)
				},
				inspect: func(path, number string) (guestVolumeMounts, error) {
					if attempted && tc.busyMount {
						return guestVolumeMounts{deviceCount: 1}, nil
					}
					return guestVolumeMounts{}, nil
				},
				ioctl: func(fd int, code uint, value int) error {
					calls = append(calls, "flush")
					if code != unix.BLKFLSBUF || value != 0 {
						t.Fatalf("flush ioctl %#x arg %d", code, value)
					}
					if attempted {
						return tc.proofErr
					}
					return nil
				},
				setBlockMode: func(fd int, code uint, mode int) error {
					calls = append(calls, "mode")
					if code != unix.BLKROSET || tc.readOnly && mode != 1 || !tc.readOnly && mode != 0 {
						t.Fatalf("mode ioctl %#x arg %d", code, mode)
					}
					return nil
				},
				mount: func(source, target, fs string, flags uintptr, data string) error {
					calls = append(calls, "mount")
					attempted = true
					if source != fdPath(dev.fd) || !strings.HasPrefix(target, "/proc/self/fd/") || fs != "ext4" || (flags&unix.MS_RDONLY != 0) != tc.readOnly {
						t.Fatalf("mount source=%s target=%s fs=%s flags=%#x", source, target, fs, flags)
					}
					got, err := os.Stat(target)
					if err != nil {
						t.Fatal(err)
					}
					want, err := os.Stat(filepath.Join(root, "mnt", "data"))
					if err != nil || !os.SameFile(got, want) {
						t.Fatalf("mount did not use the pinned request target: %v", err)
					}
					return unix.EINVAL
				},
			}
			err := ops.mountGuestVolumeDevice(t.Context(), t.Context(), root, req, dev)
			wantProof := tc.proofErr == nil && !tc.busyMount
			if !errors.Is(err, unix.EINVAL) || errors.Is(err, errGuestVolumeSafeRollback) != wantProof {
				t.Fatalf("mount proof result = %v, want proven=%t", err, wantProof)
			}
			wantCalls := []string{"claim", "flush", "mode", "mount", "claim"}
			if tc.proofErr != unix.EBUSY && !tc.busyMount {
				wantCalls = append(wantCalls, "flush")
			}
			if !reflect.DeepEqual(calls, wantCalls) {
				t.Fatalf("operations=%v want %v", calls, wantCalls)
			}
		})
	}
}

func TestGuestVolumeResumeChecksIdentityAndMode(t *testing.T) {
	root := t.TempDir()
	const path = "/mnt/data"
	pin, err := pinGuestVolumeTarget(root, path, true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := guestVolumeMountID(pin.target)
	pin.close()
	if err != nil {
		t.Fatal(err)
	}
	dev := testGuestVolumeDevice(t)
	entry := func(id uint64, device, mountRoot, mountPath, mountMode, fs, blockMode string) string {
		return fmt.Sprintf("%d 2 %s %s %s %s,relatime shared:1 - %s /untrusted-source %s,errors=remount-ro\n", id, device, mountRoot, mountPath, mountMode, fs, blockMode)
	}
	matching := entry(id, dev.number, "/", path, "ro", "ext4", "ro")
	for _, tc := range []struct {
		name, info string
		blockRO    uint32
		resume, ok bool
	}{
		{"exact", matching, 1, true, true},
		{"without-resume", matching, 1, false, false},
		{"stacked", matching + entry(id+1, "0:1", "/", path, "ro", "tmpfs", "ro"), 1, true, false},
		{"alias", matching + entry(id+1, dev.number, "/", "/data/other", "ro", "ext4", "ro"), 1, true, false},
		{"wrong-device", entry(id, "0:1", "/", path, "ro", "ext4", "ro"), 1, true, false},
		{"wrong-fs", entry(id, dev.number, "/", path, "ro", "xfs", "ro"), 1, true, false},
		{"subtree-bind", entry(id, dev.number, "/subtree", path, "ro", "ext4", "ro"), 1, true, false},
		{"hidden", entry(id+1, dev.number, "/", path, "ro", "ext4", "ro"), 1, true, false},
		{"mount-mode", entry(id, dev.number, "/", path, "rw", "ext4", "ro"), 1, true, false},
		{"superblock-mode", entry(id, dev.number, "/", path, "ro", "ext4", "rw"), 1, true, false},
		{"device-mode", matching, 0, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops := linuxGuestVolumes{
				inspect: func(path, device string) (guestVolumeMounts, error) {
					return parseGuestVolumeMounts(strings.NewReader(tc.info), path, device)
				},
				openBlock: func(_ string, flags int, _ uint32) (int, error) {
					if flags&unix.O_EXCL != 0 {
						return -1, unix.EBUSY
					}
					return unix.Dup(dev.fd)
				},
				getBlockMode: func(_ int, code uint) (uint32, error) {
					if code != unix.BLKROGET {
						t.Fatalf("mode query ioctl %#x", code)
					}
					return tc.blockRO, nil
				},
				mount: func(string, string, string, uintptr, string) error {
					t.Fatal("attempted to mount onto an occupied target")
					return nil
				},
			}
			req := guestvolume.Request{Device: "/dev/vdb", MountPath: path, SizeBytes: 1048576, ReadOnly: true, ResumeExisting: tc.resume}
			err := ops.mountGuestVolumeDevice(t.Context(), t.Context(), root, req, dev)
			if (err == nil) != tc.ok || errors.Is(err, errGuestVolumeSafeRollback) {
				t.Fatalf("resume result = %v, want success=%t", err, tc.ok)
			}
		})
	}
}

func TestGuestVolumeRequireExistingIsVerifyOnly(t *testing.T) {
	root := t.TempDir()
	const path = "/mnt/data"
	pin, err := pinGuestVolumeTarget(root, path, true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := guestVolumeMountID(pin.target)
	pin.close()
	if err != nil {
		t.Fatal(err)
	}
	dev := testGuestVolumeDevice(t)
	entry := func(mountID uint64, device, target, mountMode, fs, superMode string) string {
		return fmt.Sprintf("%d 2 %s / %s %s - %s /dev/vdb %s\n", mountID, device, target, mountMode, fs, superMode)
	}
	ro := entry(id, dev.number, path, "ro", "ext4", "ro")
	rw := entry(id, dev.number, path, "rw", "ext4", "rw")
	for _, tc := range []struct {
		name, target, info string
		readOnly           bool
		blockRO            uint32
		wantModeQuery      bool
		wantConflict       bool
	}{
		{"read-only", path, ro, true, 1, true, false},
		{"writable", path, rw, false, 0, true, false},
		{"missing-target", "/mnt/absent/vol", "", false, 0, false, true},
		{"unmounted", path, "", false, 0, false, true},
		{"wrong-device", path, entry(id, "0:1", path, "rw", "ext4", "rw"), false, 0, false, true},
		{"wrong-fs", path, entry(id, dev.number, path, "rw", "xfs", "rw"), false, 0, false, true},
		{"hidden-mount", path, entry(id+1, dev.number, path, "rw", "ext4", "rw"), false, 0, false, true},
		{"stacked", path, rw + entry(id+1, "0:1", path, "rw", "tmpfs", "rw"), false, 0, false, true},
		{"device-alias", path, rw + entry(id+1, dev.number, "/mnt/alias", "rw", "ext4", "rw"), false, 0, false, true},
		{"submount", path, rw + entry(id+1, "0:1", path+"/sub", "rw", "tmpfs", "rw"), false, 0, false, true},
		{"wrong-mount-mode", path, rw, true, 1, false, true},
		{"wrong-superblock-mode", path, entry(id, dev.number, path, "rw", "ext4", "ro"), false, 0, false, true},
		{"read-only-block-for-rw", path, rw, false, 1, true, true},
		{"writable-block-for-ro", path, ro, true, 0, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			modeQueries := 0
			ops := linuxGuestVolumes{
				inspect: func(target, device string) (guestVolumeMounts, error) {
					return parseGuestVolumeMounts(strings.NewReader(tc.info), target, device)
				},
				openBlock: func(path string, flags int, _ uint32) (int, error) {
					if path != fdPath(dev.fd) || flags != unix.O_RDONLY|unix.O_CLOEXEC {
						t.Fatalf("verify-only opened block device %q with %#x", path, flags)
					}
					return unix.Dup(dev.fd)
				},
				getBlockMode: func(_ int, code uint) (uint32, error) {
					if code != unix.BLKROGET {
						t.Fatalf("unexpected ioctl %#x", code)
					}
					modeQueries++
					return tc.blockRO, nil
				},
				mount: func(string, string, string, uintptr, string) error {
					t.Fatal("verify-only attempted to mount a device")
					return nil
				},
			}
			req := guestvolume.Request{Device: "/dev/vdb", MountPath: tc.target, SizeBytes: 1048576, ReadOnly: tc.readOnly, RequireExisting: true}
			err := ops.mountGuestVolumeDevice(t.Context(), t.Context(), root, req, dev)
			if tc.wantConflict && !errors.Is(err, errGuestVolumeBusy) || !tc.wantConflict && err != nil {
				t.Fatalf("verify-only result = %v; want conflict=%t", err, tc.wantConflict)
			}
			if modeQueries > 1 || (modeQueries == 1) != tc.wantModeQuery {
				t.Fatalf("queried block mode %d times; want query=%t", modeQueries, tc.wantModeQuery)
			}
			if _, err := os.Stat(filepath.Join(root, "mnt", "absent")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("verify-only created missing target: %v", err)
			}
		})
	}
}

func TestGuestVolumeQuiesceSyncsWritableMountDespiteReadOnlyRequest(t *testing.T) {
	root := t.TempDir()
	req := guestvolume.Request{MountPath: "/mnt/data", ReadOnly: true}
	pin, err := pinGuestVolumeTarget(root, req.MountPath, true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := guestVolumeMountID(pin.target)
	pin.close()
	if err != nil {
		t.Fatal(err)
	}
	ops := linuxGuestVolumes{
		inspect: func(string, string) (guestVolumeMounts, error) {
			return guestVolumeMounts{targetCount: 1, deviceCount: 1, matchingMountID: id, writable: true}, nil
		},
		sync: func(int) error { return unix.EIO },
	}
	err = ops.quiesceGuestVolumeDevice(t.Context(), root, req, testGuestVolumeDevice(t), false)
	if !errors.Is(err, unix.EIO) {
		t.Fatalf("read-only request hid a writable mount's sync error: %v", err)
	}
}

func TestGuestVolumeAbsentUnmountRequiresExclusiveFlush(t *testing.T) {
	for _, tc := range []struct {
		name           string
		openErr, ioErr error
		otherMount     bool
		wantErr        error
		wantFlush      bool
	}{
		{name: "safe-retry", wantFlush: true},
		{name: "busy-other-namespace", openErr: unix.EBUSY, wantErr: errGuestVolumeBusy},
		{name: "mounted-at-alias", otherMount: true, wantErr: errGuestVolumeBusy},
		{name: "flush-failed", ioErr: unix.EIO, wantErr: unix.EIO, wantFlush: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := testGuestVolumeDevice(t)
			flushed := false
			ops := linuxGuestVolumes{
				openBlock: func(path string, flags int, _ uint32) (int, error) {
					if path != fdPath(dev.fd) || flags != unix.O_RDONLY|unix.O_EXCL|unix.O_CLOEXEC {
						t.Fatalf("proof path=%s flags=%#x", path, flags)
					}
					if tc.openErr != nil {
						return -1, tc.openErr
					}
					return unix.Dup(dev.fd)
				},
				inspect: func(string, string) (guestVolumeMounts, error) {
					if tc.otherMount {
						return guestVolumeMounts{deviceCount: 1}, nil
					}
					return guestVolumeMounts{}, nil
				},
				ioctl: func(_ int, code uint, arg int) error {
					if code != unix.BLKFLSBUF || arg != 0 {
						t.Fatalf("flush ioctl %#x arg %d", code, arg)
					}
					flushed = true
					return tc.ioErr
				},
			}
			err := ops.quiesceGuestVolumeDevice(t.Context(), t.TempDir(), guestvolume.Request{MountPath: "/mnt/absent"}, dev, true)
			if !errors.Is(err, tc.wantErr) || flushed != tc.wantFlush {
				t.Fatalf("unmount err=%v flushed=%t, want %v/%t", err, flushed, tc.wantErr, tc.wantFlush)
			}
		})
	}
}

func TestGuestVolumeUnmountClosesTargetThenProvesIdle(t *testing.T) {
	for _, tc := range []struct {
		name              string
		unmountErr, claim error
		want              error
	}{
		{"locally-busy", unix.EBUSY, nil, errGuestVolumeBusy},
		{"busy-after-local-unmount", nil, unix.EBUSY, errGuestVolumeBusy},
		{"idle-and-flushed", nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pin, err := pinGuestVolumeTarget(t.TempDir(), "/mnt/data", true)
			if err != nil {
				t.Fatal(err)
			}
			defer pin.close()
			dev := testGuestVolumeDevice(t)
			originalTargetFD := pin.target
			unmounted, flushed := false, false
			ops := linuxGuestVolumes{
				unmount: func(target string, flags int) error {
					if target != fdPath(pin.parent)+"/data" || flags != unix.UMOUNT_NOFOLLOW {
						t.Fatalf("unmount target=%s flags=%#x", target, flags)
					}
					if _, err := unix.FcntlInt(uintptr(originalTargetFD), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
						t.Fatalf("target fd is still held: %v", err)
					}
					unmounted = tc.unmountErr == nil
					return tc.unmountErr
				},
				openBlock: func(path string, flags int, _ uint32) (int, error) {
					if !unmounted || path != fdPath(dev.fd) || flags != unix.O_RDONLY|unix.O_EXCL|unix.O_CLOEXEC {
						t.Fatalf("unexpected proof before successful unmount: path=%s flags=%#x", path, flags)
					}
					if tc.claim != nil {
						return -1, tc.claim
					}
					return unix.Dup(dev.fd)
				},
				inspect: func(string, string) (guestVolumeMounts, error) { return guestVolumeMounts{}, nil },
				ioctl: func(_ int, code uint, _ int) error {
					flushed = code == unix.BLKFLSBUF
					return nil
				},
			}
			err = ops.unmountGuestVolumeTarget(dev, &pin)
			if !errors.Is(err, tc.want) || flushed != (tc.want == nil) {
				t.Fatalf("unmount err=%v flushed=%t, want err=%v", err, flushed, tc.want)
			}
		})
	}
}

func TestGuestVolumePinnedMountNamespace(t *testing.T) {
	const childRoot = "CELLGLEN_TEST_VOLUME_MOUNT_ROOT"
	if root := os.Getenv(childRoot); root != "" {
		p, err := pinGuestVolumeTarget(root, "/mnt/data", true)
		if err != nil {
			t.Fatal(err)
		}
		defer p.close()
		dest, moved := filepath.Join(root, "mnt", "data"), filepath.Join(root, "mnt", "moved")
		if err := os.WriteFile(filepath.Join(dest, "original"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(dest, moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(dest, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dest, "replacement"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		// A user namespace can mount tmpfs, not ext4. Exercise the real
		// mount(2) target resolution despite replacing the request path.
		if err := unix.Mount("none", fdPath(p.target), "tmpfs", 0, "size=4096"); err != nil {
			t.Fatalf("mount through a pinned target: %v", err)
		}
		if _, err := os.Stat(filepath.Join(moved, "original")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("mount did not cover the pinned directory: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dest, "replacement")); err != nil {
			t.Fatalf("mount covered the replacement directory: %v", err)
		}
		p.closeTarget()
		if err := unix.Unmount(fdPath(p.parent)+"/moved", unix.UMOUNT_NOFOLLOW); err != nil {
			t.Fatalf("unmount through a pinned parent: %v", err)
		}
		if _, err := os.Stat(filepath.Join(moved, "original")); err != nil {
			t.Fatalf("unmount did not uncover pinned directory: %v", err)
		}
		return
	}

	testuserns.Require(t, "-Urm")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "unshare", "-Urm", exe, "-test.run=^TestGuestVolumePinnedMountNamespace$")
	cmd.Env = append(os.Environ(), childRoot+"="+t.TempDir())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated mount test: %v\n%s", err, out)
	}
}
