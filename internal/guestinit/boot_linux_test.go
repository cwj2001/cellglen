// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package guestinit

import (
	"os"
	"path/filepath"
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
