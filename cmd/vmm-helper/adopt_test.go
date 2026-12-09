package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"testing"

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
