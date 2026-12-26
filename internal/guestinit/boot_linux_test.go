// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package guestinit

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestBootRefusesNonPID1(t *testing.T) {
	if os.Getpid() == 1 {
		t.Skip("test requires a non-init process")
	}
	if err := Boot(); err == nil || !strings.Contains(err.Error(), "PID 1") {
		t.Fatalf("Boot() outside PID 1 = %v, want PID 1 error", err)
	}
}

func TestPowerOffLifecycle(t *testing.T) {
	bootErr := errors.New("guest mount /proc: mount failed")
	for _, tc := range []struct {
		name      string
		pid       int
		cause     error
		rebootErr error
		want      []string
	}{
		{"boot and poweroff failures", 1, bootErr, unix.EPERM, []string{
			"cellglen-envd: guest mount /proc: mount failed\n",
			"sync",
			"power off",
			"cellglen-envd: power off guest: " + unix.EPERM.Error() + "\n",
			"wait",
		}},
		{"daemon returns normally", 1, nil, nil, []string{"sync", "power off", "wait"}},
		{"not PID 1 with failure", 2, bootErr, nil, nil},
		{"not PID 1 without failure", 2, nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			powerOff(tc.pid, tc.cause,
				func(line string) { events = append(events, line) },
				func() { events = append(events, "sync") },
				func(cmd int) error {
					if cmd != unix.LINUX_REBOOT_CMD_POWER_OFF {
						t.Errorf("reboot command %#x; want poweroff", cmd)
					}
					events = append(events, "power off")
					return tc.rebootErr
				},
				func() { events = append(events, "wait") },
			)
			if !slices.Equal(events, tc.want) {
				t.Fatalf("lifecycle events = %q; want %q", events, tc.want)
			}
		})
	}
}

func TestBootConsoleRejectsUnsafeDevicesAndTriesFallback(t *testing.T) {
	dev := t.TempDir()
	serial := filepath.Join(dev, "ttyS0")
	if err := unix.Mkfifo(serial, 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	const original = "leave untouched\n"
	if err := os.WriteFile(outside, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dev, "console")); err != nil {
		t.Fatal(err)
	}
	fd := openTestBootDir(t, dev)
	const wantSerial = "unexpected /dev/ttyS0 device"
	const wantConsole = "unexpected /dev/console device"
	if err := writeConsoleLine(fd, "nodev\tfuse\n", false); err == nil || err.Error() != wantSerial {
		t.Fatalf("FUSE serial write: %v; want %s", err, wantSerial)
	}
	if err := writeConsoleLine(fd, "fatal failure\n", true); err == nil || err.Error() != wantSerial+"\n"+wantConsole {
		t.Fatalf("fatal console write: %v; want both devices rejected in order", err)
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != original {
		t.Fatalf("redirected console write: %q, %v", got, err)
	}
}

func TestBootConsoleRejectsUntrustedDev(t *testing.T) {
	root := t.TempDir()
	dev := filepath.Join(root, "dev")
	if err := os.Mkdir(dev, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dev, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := writeBootConsole(openTestBootDir(t, root), "fatal failure\n", true); err == nil || !strings.Contains(err.Error(), "exclusively writable") {
		t.Fatalf("attempted to use untrusted /dev: %v", err)
	}
}

func TestReportGuestFUSE(t *testing.T) {
	dir := t.TempDir()
	fs := filepath.Join(dir, "filesystems")
	proc := openTestBootDir(t, dir)
	const fuseLine = "nodev\tfuse\n"
	if err := os.WriteFile(fs, []byte("nodev\tfusectl\n"+fuseLine), 0o600); err != nil {
		t.Fatal(err)
	}
	var marker strings.Builder
	consoleErr := errors.New("serial console unavailable")
	err := reportGuestFUSE(proc, func(line string) error {
		marker.WriteString(line)
		return consoleErr
	})
	if marker.String() != fuseLine || !errors.Is(err, consoleErr) {
		t.Fatalf("FUSE marker %q, error %v; want %q and console error", marker.String(), err, fuseLine)
	}
	if err := os.WriteFile(fs, []byte("nodev\tfusectl\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reportGuestFUSE(proc, func(line string) error {
		t.Fatalf("reported unsupported FUSE as %q", line)
		return nil
	}); err == nil || err.Error() != "kernel lacks FUSE support" {
		t.Fatalf("filesystems without FUSE = %v; want unsupported", err)
	}
}

func openTestBootDir(t *testing.T, dir string) int {
	t.Helper()
	fd, err := openBootDir(unix.AT_FDCWD, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

func testBootOwner() bootOwner { return bootOwner{uint32(os.Geteuid()), uint32(os.Getegid())} }

func TestSetupBootFilesReplacesEntriesWithoutFollowingThem(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	etc := filepath.Join(dir, "etc")
	if err := os.Mkdir(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	protected := filepath.Join(outside, "protected")
	const sentinel = "must remain unchanged\n"
	if err := os.WriteFile(protected, []byte(sentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(protected, filepath.Join(etc, "resolv.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(protected, filepath.Join(etc, "hosts")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(etc, "hostname"), 0o600); err != nil {
		t.Fatal(err)
	}
	owner := testBootOwner()
	if err := owner.setupBootFiles(openTestBootDir(t, dir)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct{ name, content string }{
		{"hostname", "cellglen\n"},
		{"resolv.conf", "options timeout:1 attempts:1 ndots:1\nnameserver 127.0.0.1\n"},
		{"hosts", "127.0.0.1 localhost\n::1 localhost\n172.30.0.1 host.cellglen.internal\n"},
	} {
		p := filepath.Join(etc, want.name)
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			t.Fatal(err)
		}
		if st.Mode != unix.S_IFREG|0o644 || st.Nlink != 1 || st.Uid != owner.uid || st.Gid != owner.gid {
			t.Fatalf("%s not a new regular file owned by %d:%d with mode 0644: %+v", p, owner.uid, owner.gid, st)
		}
		if got, err := os.ReadFile(p); err != nil || string(got) != want.content {
			t.Fatalf("%s = %q, %v; want %q", p, got, err, want.content)
		}
	}
	if got, err := os.ReadFile(protected); err != nil || string(got) != sentinel {
		t.Fatalf("link target modified: %q, %v", got, err)
	}
	if info, err := os.Stat(protected); err != nil || info.Mode() != 0o600 {
		t.Fatalf("link target permissions changed: %v, %v", info, err)
	}
	if err := owner.checkDirectory(openTestBootDir(t, filepath.Join(dir, "dataset")), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestSetupBootFilesRejectsUntrustedDirectories(t *testing.T) {
	for _, name := range []string{"etc", "dataset"} {
		t.Run(name+" symlink", func(t *testing.T) {
			dir, outside := t.TempDir(), t.TempDir()
			if err := os.Chmod(outside, 0o710); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
			if err := testBootOwner().setupBootFiles(openTestBootDir(t, dir)); err == nil {
				t.Fatalf("accepted symlinked /%s", name)
			}
			if info, err := os.Stat(outside); err != nil || info.Mode() != os.ModeDir|0o710 {
				t.Fatalf("target directory changed: %v, %v", info, err)
			}
			if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
				t.Fatalf("wrote through /%s symlink: %v, %v", name, entries, err)
			}
		})
	}
	t.Run("writable etc", func(t *testing.T) {
		dir := t.TempDir()
		etc := filepath.Join(dir, "etc")
		if err := os.Mkdir(etc, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(etc, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := testBootOwner().setupBootFiles(openTestBootDir(t, dir)); err == nil {
			t.Fatal("accepted writable /etc")
		}
		if entries, err := os.ReadDir(etc); err != nil || len(entries) != 0 {
			t.Fatalf("wrote to untrusted /etc: %v, %v", entries, err)
		}
	})
}

func TestBootStorageStage(t *testing.T) {
	run, outside := t.TempDir(), t.TempDir()
	runFD := openTestBootDir(t, run)
	stage := filepath.Join(run, storageStageName)
	owner := testBootOwner()
	if present, err := owner.storageStageExists(runFD); err != nil || present {
		t.Fatalf("missing stage: %t, %v", present, err)
	}
	if err := os.Symlink(outside, stage); err != nil {
		t.Fatal(err)
	}
	if present, err := owner.storageStageExists(runFD); err == nil || present {
		t.Fatalf("accepted staging symlink: %t, %v", present, err)
	}
	if err := owner.createStorageStage(runFD); err == nil {
		t.Fatal("followed staging symlink")
	}
	if err := os.Remove(stage); err != nil {
		t.Fatal(err)
	}
	if err := owner.createStorageStage(runFD); err != nil {
		t.Fatal(err)
	}
	if present, err := owner.storageStageExists(runFD); err != nil || !present {
		t.Fatalf("ready stage: %t, %v", present, err)
	}
	if err := os.Chmod(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.storageStageExists(runFD); err == nil {
		t.Fatal("accepted a staging directory accessible to other users")
	}
}
