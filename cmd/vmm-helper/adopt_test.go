package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func helperFixture(t *testing.T) *authority {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("helper authority fixtures require root")
	}
	root := t.TempDir()
	c := firecracker.JailConfig{UIDBase: 2000000, Slots: 8, NodeUID: 1004, Home: filepath.Join(root, "home"), StateDir: filepath.Join(root, "state"), Firecracker: filepath.Join(root, "firecracker"), Kernel: filepath.Join(root, "kernel"), CgroupRoot: "/sys/fs/cgroup", MaxCaptureMiB: 64, ControlAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	for _, d := range []string{c.Home, c.StateDir, filepath.Join(c.Home, "vms"), filepath.Join(c.Home, "snapshots")} {
		if err := os.MkdirAll(d, 0711); err != nil {
			t.Fatal(err)
		}
	}
	mountStateFixture(t, c.StateDir, unix.MS_NOSUID|unix.MS_NOEXEC)
	for _, p := range []string{c.Firecracker, c.Kernel} {
		if err := os.WriteFile(p, []byte("test"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chown(c.Home, c.NodeUID, c.NodeUID); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "config.json")
	b, _ := json.Marshal(c)
	if err := os.WriteFile(path, b, 0644); err != nil {
		t.Fatal(err)
	}
	previous, previousCurrent := jailConfigPath, current
	jailConfigPath = path
	t.Setenv("SUDO_UID", "1004")
	t.Setenv("SUDO_GID", "1004")
	h, err := openAuthority()
	if err != nil {
		t.Fatal(err)
	}
	current = h
	t.Cleanup(func() { h.close(); jailConfigPath = previous; current = previousCurrent })
	if err = save(state{ID: "vm", Index: 3}); err != nil {
		t.Fatal(err)
	}
	return h
}

func mountStateFixture(t *testing.T, path string, flags uintptr) {
	t.Helper()
	if err := unix.Mount(path, path, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(path, 0); err != nil {
			t.Error("state mount cleanup:", err)
		}
	})
	if err := unix.Mount("", path, "", unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("", path, "", unix.MS_BIND|unix.MS_REMOUNT|flags, ""); err != nil {
		t.Fatal(err)
	}
}
func nodeFile(t *testing.T, h *authority, name string) string {
	t.Helper()
	p := filepath.Join(h.config.Home, name)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(name), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(p, h.config.NodeUID, h.gid); err != nil {
		t.Fatal(err)
	}
	return p
}
func adoptFixture(t *testing.T) (dir, dest string, vmUID int) {
	t.Helper()
	h := helperFixture(t)
	vmUID = 2000003
	vm, err := newVM("vm")
	if err != nil {
		t.Fatal(err)
	}
	vm.Close()
	dir = filepath.Join(h.config.StateDir, "vms", "vm")
	dest = filepath.Join(h.config.Home, "snapshots", "capture")
	for _, d := range []string{filepath.Join(dir, "out"), dest} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chown(filepath.Join(dir, "out"), vmUID, vmUID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dest, h.config.NodeUID, h.gid); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"snapshot.mem", "snapshot.state"} {
		p := filepath.Join(dir, "out", name)
		if err := os.WriteFile(p, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(p, vmUID, vmUID); err != nil {
			t.Fatal(err)
		}
	}
	return
}
func owner(t *testing.T, p string) int {
	t.Helper()
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return int(info.Sys().(*syscall.Stat_t).Uid)
}

// These descriptors exercise sealing, receipt handling, and publication without
// requiring root or a mount namespace. Only the credential-changing exec is
// replaced; the test copier runs the real child file operations.
func captureAdoptionDirs(t *testing.T) (out, staging, dest *os.File) {
	t.Helper()
	root := t.TempDir()
	openDir := func(name string) *os.File {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		dir, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { dir.Close() })
		return dir
	}
	out, staging, dest = openDir("out"), openDir("staging"), openDir("dest")
	for _, name := range []string{"snapshot.mem", "snapshot.state"} {
		if err := os.WriteFile(filepath.Join(out.Name(), name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return out, staging, dest
}

func TestAdoptCaptureReplayByDurability(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ephemeral bool
	}{{"durable", false}, {"ephemeral", true}} {
		t.Run(tc.name, func(t *testing.T) {
			out, staging, dest := captureAdoptionDirs(t)
			h := &authority{config: firecracker.JailConfig{NodeUID: os.Geteuid()}}
			var batches [][]string
			adoptMode := func(ephemeral bool) error {
				return h.adoptCapture(os.Getegid(), os.Geteuid(), 1<<20, "capture", ephemeral, out, staging, dest, func(_ int, pairs []captureCopyPair) error {
					var names []string
					for _, pair := range pairs {
						names = append(names, pair.source.Name())
					}
					batches = append(batches, names)
					return copyCaptureFiles(pairs)
				})
			}
			read := func(path string) []byte {
				t.Helper()
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			mem := filepath.Join(dest.Name(), "snapshot.mem")
			state := filepath.Join(dest.Name(), "snapshot.state")
			receiptPath := filepath.Join(staging.Name(), "adoption.json")
			if err := os.WriteFile(state, []byte("collision"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := adoptMode(tc.ephemeral); !errors.Is(err, os.ErrExist) {
				t.Fatalf("second publication should refuse collision: %v", err)
			}
			if got := string(read(mem)); got != "snapshot.mem" {
				t.Fatalf("first publication: %q", got)
			}
			if got := string(read(state)); got != "collision" {
				t.Fatalf("second publication replaced collision: %q", got)
			}
			first, err := os.Stat(mem)
			if err != nil {
				t.Fatal(err)
			}
			var receipt map[string]json.RawMessage
			if err := json.Unmarshal(read(receiptPath), &receipt); err != nil {
				t.Fatal(err)
			}
			if mode, present := receipt["ephemeral"]; present != tc.ephemeral || present && string(mode) != "true" {
				t.Fatalf("stored durability mode: %q (present %t)", mode, present)
			}

			// Model losing the first Done update after publication and source
			// unlink. The first copy is still proven while the second needs a copy.
			receipt["Done"] = json.RawMessage("{}")
			b, err := json.Marshal(receipt)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(receiptPath, b, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(state); err != nil {
				t.Fatal(err)
			}
			if err := adoptMode(!tc.ephemeral); err == nil || !strings.Contains(err.Error(), "durability mode changed") {
				t.Fatalf("partial replay accepted opposite mode: %v", err)
			}
			if got := read(receiptPath); !bytes.Equal(got, b) {
				t.Fatal("mode mismatch rewrote partial receipt")
			}
			if got := string(read(filepath.Join(staging.Name(), "snapshot.state"))); got != "snapshot.state" {
				t.Fatalf("mode mismatch disturbed pending source: %q", got)
			}
			for range 2 {
				if err := adoptMode(tc.ephemeral); err != nil {
					t.Fatal(err)
				}
			}
			if err := adoptMode(!tc.ephemeral); err == nil || !strings.Contains(err.Error(), "durability mode changed") {
				t.Fatalf("completed replay accepted opposite mode: %v", err)
			}
			if want := [][]string{{"snapshot.mem", "snapshot.state"}, {"snapshot.state"}}; !reflect.DeepEqual(batches, want) {
				t.Fatalf("copy batches = %v, want %v", batches, want)
			}
			replayed, err := os.Stat(mem)
			if err != nil || !os.SameFile(first, replayed) {
				t.Fatalf("partial replay replaced delivered inode: %v", err)
			}
			if got := string(read(state)); got != "snapshot.state" {
				t.Fatalf("retried publication: %q", got)
			}
			entries, err := os.ReadDir(staging.Name())
			if err != nil || len(entries) != 1 || entries[0].Name() != "adoption.json" {
				t.Fatalf("completed replay did not clean staging: %v, %v", entries, err)
			}
		})
	}
}

func TestAdoptCaptureChecksBothSourceStamps(t *testing.T) {
	for _, phase := range []string{"before-copy", "after-copy"} {
		for _, name := range []string{"snapshot.mem", "snapshot.state"} {
			t.Run(phase+"/"+name, func(t *testing.T) {
				out, staging, dest := captureAdoptionDirs(t)
				h := &authority{config: firecracker.JailConfig{NodeUID: os.Geteuid()}}
				attempts := 0
				copyContents := func(_ int, pairs []captureCopyPair) error {
					attempts++
					change := func() {
						stale := time.Unix(1, 0)
						if err := os.Chtimes(filepath.Join(staging.Name(), name), stale, stale); err != nil {
							t.Fatal(err)
						}
					}
					if phase == "before-copy" {
						change()
					}
					if err := copyCaptureFiles(pairs); err != nil {
						return err
					}
					if phase == "after-copy" {
						change()
					}
					return nil
				}
				for range 2 {
					err := h.adoptCapture(os.Getegid(), os.Geteuid(), 1<<20, "capture", true, out, staging, dest, copyContents)
					if err == nil || !strings.Contains(err.Error(), "changed size or mtime") {
						t.Fatalf("stale source accepted: %v", err)
					}
				}
				if attempts != 1 {
					t.Fatalf("replay copied source after its stamp changed: %d copy attempts", attempts)
				}
				if _, err := os.Stat(filepath.Join(dest.Name(), name)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("stale source was published: %v", err)
				}
				temps, err := filepath.Glob(filepath.Join(dest.Name(), ".vmm-capture-*"))
				if err != nil || len(temps) != 0 {
					t.Fatalf("copy failure left temporary file(s): %v, %v", temps, err)
				}
			})
		}
	}
}

func TestAdoptCaptureRetriesFailedClose(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ephemeral bool
	}{{"durable", false}, {"ephemeral", true}} {
		t.Run(tc.name, func(t *testing.T) {
			out, staging, dest := captureAdoptionDirs(t)
			h := &authority{config: firecracker.JailConfig{NodeUID: os.Geteuid()}}
			var batches [][]string
			adopt := func() error {
				return h.adoptCapture(os.Getegid(), os.Geteuid(), 1<<20, "capture", tc.ephemeral, out, staging, dest, func(_ int, pairs []captureCopyPair) error {
					var names []string
					for _, pair := range pairs {
						names = append(names, pair.source.Name())
					}
					batches = append(batches, names)
					return copyCaptureFiles(pairs)
				})
			}
			// Model delayed writeback failure: the writer is closed even on EIO.
			closes := 0
			h.closeCapture = func(f *os.File) error {
				closes++
				if err := f.Close(); err != nil {
					return err
				}
				if closes == 2 {
					return unix.EIO
				}
				return nil
			}
			if err := adopt(); !errors.Is(err, unix.EIO) {
				t.Fatalf("second close error lost: %v", err)
			}
			const mem, state = "snapshot.mem", "snapshot.state"
			entries, err := os.ReadDir(dest.Name())
			if err != nil || len(entries) != 1 || entries[0].Name() != mem {
				t.Fatalf("failed target published or temporary file leaked: %v, %v", entries, err)
			}
			var receipt struct {
				Copied map[string]captureFile
				Done   map[string]bool
			}
			b, err := os.ReadFile(filepath.Join(staging.Name(), "adoption.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(b, &receipt); err != nil {
				t.Fatal(err)
			}
			if _, copied := receipt.Copied[state]; copied || receipt.Done[state] || !receipt.Done[mem] {
				t.Fatalf("unexpected partial receipt after close failure: %+v", receipt)
			}
			source := filepath.Join(staging.Name(), state)
			if b, err := os.ReadFile(source); err != nil || string(b) != state {
				t.Fatalf("pending source lost: %q, %v", b, err)
			}

			h.closeCapture = nil
			for range 2 { // successful retry, then lost-ACK replay
				if err := adopt(); err != nil {
					t.Fatal(err)
				}
			}
			if want := [][]string{{mem, state}, {state}}; !reflect.DeepEqual(batches, want) {
				t.Fatalf("copy batches = %v, want %v", batches, want)
			}
			if b, err := os.ReadFile(filepath.Join(dest.Name(), state)); err != nil || string(b) != state {
				t.Fatalf("retried target: %q, %v", b, err)
			}
			if _, err := os.Stat(source); !os.IsNotExist(err) {
				t.Fatalf("source not retired after successful retry: %v", err)
			}
		})
	}
}

func TestAdoptCaptureSyncsDirectoriesOnlyWhenDurable(t *testing.T) {
	for _, which := range []string{"staging", "destination"} {
		for _, tc := range []struct {
			name      string
			ephemeral bool
		}{{"durable", false}, {"ephemeral", true}} {
			t.Run(which+"/"+tc.name, func(t *testing.T) {
				out, staging, dest := captureAdoptionDirs(t)
				h := &authority{config: firecracker.JailConfig{NodeUID: os.Geteuid()}}
				dir := &staging
				if which == "destination" {
					dir = &dest
				}
				// O_PATH pins the directory and supports relative operations,
				// but fsync on it fails with EBADF.
				pin, err := absolute((*dir).Name(), unix.O_PATH|unix.O_DIRECTORY)
				if err != nil {
					t.Fatal(err)
				}
				defer pin.Close()
				*dir = pin
				err = h.adoptCapture(os.Getegid(), os.Geteuid(), 1<<20, "capture", tc.ephemeral, out, staging, dest, func(_ int, pairs []captureCopyPair) error {
					return copyCaptureFiles(pairs)
				})
				if tc.ephemeral && err != nil || !tc.ephemeral && !errors.Is(err, unix.EBADF) {
					t.Fatalf("unexpected result on directory without fsync: %v", err)
				}
			})
		}
	}
}

func TestAdoptMovesVMMOutputsToNodeIdempotently(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("adopt ownership checks require root")
	}
	dir, dest, uid := adoptFixture(t)
	if err := adopt(state{ID: "vm", Index: 3}, "capture"); err != nil {
		t.Fatal(err)
	}
	// Model a lost reply after cross-mount publication and source unlink, but
	// before the final Done bit reaches the root-only receipt.
	receiptPath := filepath.Join(dir, "staging", "capture", "adoption.json")
	b, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	var receipt map[string]json.RawMessage
	if err = json.Unmarshal(b, &receipt); err != nil {
		t.Fatal(err)
	}
	var copied map[string]captureFile
	if err = json.Unmarshal(receipt["Copied"], &copied); err != nil || len(copied) != 2 {
		t.Fatalf("cross-mount copy receipt missing: %v", err)
	}
	var done map[string]bool
	if err = json.Unmarshal(receipt["Done"], &done); err != nil {
		t.Fatal(err)
	}
	delete(done, "snapshot.state")
	receipt["Done"], err = json.Marshal(done)
	if err != nil {
		t.Fatal(err)
	}
	b, err = json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(receiptPath, b, 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := adopt(state{ID: "vm", Index: 3}, "capture"); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"snapshot.mem", "snapshot.state"} {
		p := filepath.Join(dest, name)
		if owner(t, p) != 1004 {
			t.Fatalf("%s not node-owned", name)
		}
		info, _ := os.Stat(p)
		if info.Mode().Perm() != 0644 {
			t.Fatalf("mode %v", info.Mode())
		}
		if b, err := os.ReadFile(p); err != nil || string(b) != name {
			t.Fatalf("paired copy for %s: %q, %v", name, b, err)
		}
	}
	statePath := filepath.Join(dest, "snapshot.state")
	if err = os.Rename(statePath, statePath+".original"); err != nil {
		t.Fatal(err)
	}
	nodeFile(t, current, "snapshots/capture/snapshot.state")
	if err = os.WriteFile(receiptPath, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err = adopt(state{ID: "vm", Index: 3}, "capture"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("redelivery accepted a replacement inode: %v", err)
	}
	second := filepath.Join(current.config.Home, "snapshots", "second")
	if err := os.Mkdir(second, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(second, 1004, 1004); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"snapshot.mem", "snapshot.state"} {
		p := filepath.Join(dir, "out", name)
		if err := os.WriteFile(p, []byte("second"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(p, uid, uid); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := adopt(state{ID: "vm", Index: 3}, "second"); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"snapshot.mem", "snapshot.state"} {
		b, err := os.ReadFile(filepath.Join(second, name))
		if err != nil || string(b) != "second" {
			t.Fatalf("second capture: %q %v", b, err)
		}
	}
	third := filepath.Join(current.config.Home, "snapshots", "third")
	if err := os.Mkdir(third, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(third, 1004, 1004); err != nil {
		t.Fatal(err)
	}
	keep := nodeFile(t, current, "snapshots/third/snapshot.mem")
	if err := os.WriteFile(keep, []byte("keep"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"snapshot.mem", "snapshot.state"} {
		p := filepath.Join(dir, "out", name)
		if err := os.WriteFile(p, []byte("must not replace"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(p, uid, uid); err != nil {
			t.Fatal(err)
		}
	}
	if err := adopt(state{ID: "vm", Index: 3}, "third"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("destination collision did not refuse: %v", err)
	}
	if b, err := os.ReadFile(keep); err != nil || string(b) != "keep" {
		t.Fatalf("existing destination replaced: %q %v", b, err)
	}
	if err := adopt(state{ID: "vm", Index: 3}, "different"); err == nil {
		t.Fatal("redelivery changed destination")
	}
}
func TestAdoptRefusesLinkedOrForeignOutputs(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("adopt ownership checks require root")
	}
	for _, attack := range []string{"hardlink", "symlink", "other-slot", "fifo"} {
		t.Run(attack, func(t *testing.T) {
			dir, dest, uid := adoptFixture(t)
			p := filepath.Join(dir, "out", "snapshot.mem")
			var err error
			switch attack {
			case "hardlink":
				err = os.Link(p, filepath.Join(dir, "out", "extra"))
			case "symlink":
				victim := filepath.Join(dir, "out", "kept")
				if err = os.WriteFile(victim, []byte("keep slot owner"), 0600); err == nil {
					err = os.Chown(victim, uid, uid)
				}
				if err == nil {
					err = os.Remove(p)
				}
				if err == nil {
					err = os.Symlink(victim, p)
				}
			case "other-slot":
				err = os.Chown(p, uid+1, uid+1)
			case "fifo":
				err = os.Remove(p)
				if err == nil {
					err = unix.Mkfifo(p, 0600)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = adopt(state{ID: "vm", Index: 3}, "capture"); err == nil {
				t.Fatal("accepted unproven output")
			}
			if _, err = os.Lstat(filepath.Join(dest, "snapshot.mem")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unsafe output delivered: %v", err)
			}
			if owner(t, current.config.Kernel) != 0 {
				t.Fatal("symlink target changed owner")
			}
			if attack == "symlink" && owner(t, filepath.Join(dir, "out", "kept")) != uid {
				t.Fatal("adopt changed a symlink target")
			}
		})
	}
}
func TestAdoptRejectsDestinationSymlinks(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("adopt ownership checks require root")
	}
	_, dest, _ := adoptFixture(t)
	if err := os.Rename(dest, dest+"-real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dest+"-real", dest); err != nil {
		t.Fatal(err)
	}
	if err := adopt(state{ID: "vm", Index: 3}, "capture"); err == nil {
		t.Fatal("accepted destination symlink")
	}
}

func TestCopyCaptureAcrossFilesystems(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("cross-filesystem capture fixture requires root")
	}
	h := helperFixture(t)
	sourceDir := t.TempDir()
	if err := unix.Mount("tmpfs", sourceDir, "tmpfs", unix.MS_NOSUID|unix.MS_NOEXEC|unix.MS_NODEV, "size=1m,mode=0700"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(sourceDir, 0); err != nil {
			t.Error(err)
		}
	})
	sourcePath := filepath.Join(sourceDir, "snapshot.mem")
	if err := os.WriteFile(sourcePath, []byte("cross-filesystem capture"), 0600); err != nil {
		t.Fatal(err)
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	destPath := filepath.Join(h.config.Home, "snapshots", "crossfs")
	if err = os.Mkdir(destPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Chown(destPath, h.config.NodeUID, h.gid); err != nil {
		t.Fatal(err)
	}
	dest, err := os.Open(destPath)
	if err != nil {
		t.Fatal(err)
	}
	defer dest.Close()
	srcStat, err := statFile(source)
	if err != nil {
		t.Fatal(err)
	}
	dstStat, err := statFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if srcStat.Dev == dstStat.Dev {
		t.Fatal("fixture did not use distinct filesystems")
	}
	var proof captureFile
	if err = copyCapture(source, dest, "snapshot.mem", captureStampOf(srcStat), func(identity captureFile) error { proof = identity; return nil }); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(destPath, "snapshot.mem"))
	if err != nil || string(b) != "cross-filesystem capture" {
		t.Fatalf("copied capture: %q %v", b, err)
	}
	if proof.Inode == 0 {
		t.Fatal("publication had no persisted identity proof")
	}
	if ok, err := copiedCaptureExists(dest, "snapshot.mem", proof); err != nil || !ok {
		t.Fatalf("published inode not proven: %v", err)
	}
	final, err := beneath(dest, "snapshot.mem", unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer final.Close()
	st, err := statFile(final)
	if err != nil {
		t.Fatal(err)
	}
	if int(st.Uid) != h.config.NodeUID || st.Mode&07777 != 0644 {
		t.Fatalf("unsafe copied metadata: uid=%d mode=%o", st.Uid, st.Mode&07777)
	}
}
