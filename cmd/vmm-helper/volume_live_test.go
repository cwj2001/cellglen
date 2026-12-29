package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/testuserns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestLiveVolumeWire(t *testing.T) {
	decoder := compileJailer(t, `
#define main jailer_main
#include "main.c"
#undef main
int main(void) {
    struct volume_request r = read_volume_request();
    printf("%d %d %d", r.op, r.slot, r.flags);
    return 0;
}`)
	decode := func(wire []byte) (string, error) {
		cmd := exec.Command(decoder)
		cmd.ExtraFiles = []*os.File{jailerRequest(t, wire)}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	for _, tc := range []struct {
		op, slot int
		cold     bool
		want     string
	}{
		{volumeAttach, 0, false, "1 0 0"}, {volumeAttach, 7, true, "1 7 1"}, {volumeDetach, 6, false, "2 6 0"},
	} {
		wire, err := volumeRequest(tc.op, tc.slot, tc.cold)
		uffdMust(t, err)
		if got, err := decode(wire[:]); err != nil || got != tc.want {
			t.Fatalf("wire %x: %q (%v), want %q", wire, got, err, tc.want)
		}
	}
	for _, slot := range []int{-1, 8, 256} {
		if _, err := volumeRequest(volumeAttach, slot, false); err == nil {
			t.Errorf("encoded slot %d", slot)
		}
	}
	for _, wire := range []string{"VMMV\x01", "VMMJ\x01\x01\x00\x00", "VMMV\x02\x01\x00\x00", "VMMV\x01\x03\x00\x00", "VMMV\x01\x01\x08\x00", "VMMV\x01\x02\x00\x01", "VMMV\x01\x01\x00\x02", "VMMV\x01\x02\x00\x00x"} {
		if out, err := decode([]byte(wire)); err == nil || !strings.Contains(out, "vmm-jailer:") {
			t.Fatalf("invalid wire %x: %s %v", wire, out, err)
		}
	}
}

func TestLiveVolumeJailerRejectsSymlink(t *testing.T) {
	probe := compileJailer(t, `
#define main jailer_main
#include "main.c"
#undef main
int main(void) {
    remove_attachment(AT_FDCWD, "vol0", "vol0", 0);
    return 0;
}`)
	dir := t.TempDir()
	uffdMust(t, os.WriteFile(filepath.Join(dir, "image"), nil, 0600))
	link := filepath.Join(dir, "vol0")
	uffdMust(t, os.Symlink("image", link))
	cmd := exec.Command(probe)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "invalid attachment") {
		t.Fatalf("symlink accepted: %s %v", out, err)
	}
	if target, err := os.Readlink(link); err != nil || target != "image" {
		t.Fatalf("link modified: %q %v", target, err)
	}
}

// Exercise the actual C entry point, with a private pivoted root that has
// neither a dynamic loader nor /proc. Both requests run outside a PID ns.
func TestLiveVolumeJailerMount(t *testing.T) {
	const child = "VMM_HELPER_TEST_LIVE_VOLUME_MOUNT"
	if os.Getenv(child) == "" {
		testuserns.Require(t, "-Urm")
		cmd := exec.Command("unshare", "-Urm", os.Args[0], "-test.run=^TestLiveVolumeJailerMount$")
		cmd.Env = append(os.Environ(), child+"=1", "VMM_HELPER_TEST_MOUNT_NS=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("private live volume mount: %v: %s", err, out)
		}
		return
	}
	probe := compileJailer(t, `
#define main jailer_main
#include "main.c"
#undef main
int main(int argc, char **argv) {
    check(mount("", "/", "", MS_PRIVATE | MS_REC, ""), "make private");
    char dir[PATH_MAX];
    if (!getcwd(dir, sizeof(dir))) fail("locate test root");
    int ns = check(open("/proc/self/ns/mnt", O_RDONLY), "pin test namespace");
    check(mount(dir, dir, "", MS_BIND, ""), "bind jail");
    check(chdir(dir), "enter bind");
    check(syscall(SYS_pivot_root, ".", "."), "test pivot");
    check(umount2(".", MNT_DETACH), "detach old root");
    check(chdir("/"), "chdir");
    check(mkdir("attachments", 0755), "attachments");
    check(mkdir("volumes", 0755), "volumes");
    int fd = check(open("volumes/vol7", O_CREAT|O_RDWR, 0600), "create blank");
    check(ftruncate(fd,512), "blank sector");
    check(close(fd), "close blank");
    check(close(check(open("attachments/vol7", O_CREAT|O_RDONLY, 0600), "make target")), "close target");
    check(mount("volumes/vol7", "attachments/vol7", "", MS_BIND, ""), "snapshot placeholder");
    // fd 3 and fd 4 carry the two authorized requests; preserve the second.
    int second = check(dup(4), "save detach");
    check(dup2(ns,4), "inherit namespace");
    if (jailer_main(argc,argv)) fail("attach");
    struct stat st, img;
    fd = check(open("attachments/vol7", O_RDWR), "Firecracker PATCH reopen");
    check(fstat(fd,&st), "mounted image");
    check(close(fd), "close image");
    check(stat("staged-volumes/box/cache-fence-1.ext4",&img), "source image");
    if (st.st_ino != img.st_ino || st.st_dev != img.st_dev) fail("wrong image");
    check(dup2(second,3),"inherit detach");
    check(dup2(ns,4),"inherit namespace again");
    if (jailer_main(argc,argv)) fail("detach");
    if (!lstat("attachments/vol7",&st) || errno != ENOENT) fail("attachment not removed");
    check(stat("volumes/vol7",&st), "blank still present");
    if (st.st_size != 512) fail("placeholder changed");
    return 0;
}`)
	dir := t.TempDir()
	path := filepath.Join(dir, "staged-volumes", "box", "cache-fence-1.ext4")
	uffdMust(t, os.MkdirAll(filepath.Dir(path), 0700))
	uffdMust(t, os.WriteFile(path, make([]byte, 1024), 0600))
	h := authority{config: firecracker.JailConfig{NodeUID: os.Geteuid()}}
	source, err := h.cloneLiveVolumeImage("box", path, os.Getegid())
	uffdMust(t, err)
	defer source.Close()
	attach, _ := volumeRequest(volumeAttach, 7, false)
	detach, _ := volumeRequest(volumeDetach, 7, false)
	cmd := exec.Command(probe)
	cmd.Dir = dir
	cmd.ExtraFiles = []*os.File{jailerRequest(t, attach[:]), jailerRequest(t, detach[:]), source}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("live mount: %v: %s", err, out)
	}
}

func TestLiveVolumeImageAuthority(t *testing.T) {
	base := t.TempDir()
	h := authority{config: firecracker.JailConfig{Home: filepath.Join(base, "home"), NodeUID: os.Geteuid()}}
	dir := filepath.Join(base, "state", "staged-volumes", "box")
	uffdMust(t, os.MkdirAll(dir, 0700))
	image := filepath.Join(dir, "cache-fence-1.ext4")
	uffdMust(t, os.WriteFile(image, make([]byte, 1024), 0600))
	f, err := h.openLiveVolumeImage("box", image, os.Getegid())
	uffdMust(t, err)
	defer f.Close()
	st, err := statFile(f)
	uffdMust(t, err)
	if st.Mode&07777 != 0660 || int(st.Gid) != os.Getegid() || int(st.Uid) != os.Geteuid() {
		t.Fatalf("staged permissions %#o %d:%d", st.Mode, st.Uid, st.Gid)
	}
	reject := func(id, path string, gid int) {
		t.Helper()
		if got, err := h.openLiveVolumeImage(id, path, gid); err == nil {
			got.Close()
			t.Fatalf("accepted image %s for %s", path, id)
		}
	}
	reject("other", image, os.Getegid())
	reject("box", image, os.Getegid()+1)
	reject("box", dir+"/../box/"+filepath.Base(image), os.Getegid())
	link := filepath.Join(dir, "link-fence-1.ext4")
	uffdMust(t, os.Symlink(image, link))
	reject("box", link, os.Getegid())
	uffdMust(t, os.Symlink(dir, filepath.Join(filepath.Dir(dir), "alias")))
	reject("alias", filepath.Join(filepath.Dir(dir), "alias", filepath.Base(image)), os.Getegid())
	custom := filepath.Join(t.TempDir(), "custom", "agent", "staged-volumes", "box", filepath.Base(image))
	uffdMust(t, os.MkdirAll(filepath.Dir(custom), 0700))
	uffdMust(t, os.WriteFile(custom, make([]byte, 512), 0600))
	opened, err := h.openLiveVolumeImage("box", custom, os.Getegid())
	uffdMust(t, err)
	uffdMust(t, opened.Close())
	for _, private := range []string{dir, filepath.Dir(dir)} {
		uffdMust(t, os.Chmod(private, 0755))
		reject("box", image, os.Getegid())
		uffdMust(t, os.Chmod(private, 0700))
	}
	alias := filepath.Join(base, "staged-volumes")
	uffdMust(t, os.Symlink(filepath.Dir(dir), alias))
	reject("box", filepath.Join(alias, "box", filepath.Base(image)), os.Getegid())
	uffdMust(t, os.Symlink(filepath.Join(base, "state"), filepath.Join(base, "linked-state")))
	reject("box", filepath.Join(base, "linked-state", "staged-volumes", "box", filepath.Base(image)), os.Getegid())
	other := filepath.Join(base, "not-staging", "box", filepath.Base(image))
	uffdMust(t, os.MkdirAll(filepath.Dir(other), 0700))
	uffdMust(t, os.WriteFile(other, make([]byte, 512), 0600))
	reject("box", other, os.Getegid())
	badName := filepath.Join(dir, "cache.ext4")
	uffdMust(t, os.WriteFile(badName, make([]byte, 512), 0600))
	reject("box", badName, os.Getegid())
	uffdMust(t, os.Chmod(image, 0644))
	reject("box", image, os.Getegid())
	uffdMust(t, os.Chmod(image, 0600))
	uffdMust(t, os.Link(image, filepath.Join(dir, "another")))
	reject("box", image, os.Getegid())
	uffdMust(t, os.Remove(filepath.Join(dir, "another")))
	uffdMust(t, os.Truncate(image, 513))
	reject("box", image, os.Getegid())
	uffdMust(t, os.Remove(image))
	uffdMust(t, unix.Mkfifo(image, 0600))
	reject("box", image, os.Getegid())
}

func TestLiveVolumeNamespaceIdentity(t *testing.T) {
	self, alive, err := firecracker.ProcessIdentity(os.Getpid())
	if err != nil || !alive {
		t.Fatalf("process identity: %v %v", alive, err)
	}
	jail, err := os.Open("/")
	uffdMust(t, err)
	defer jail.Close()
	ns, root, err := pinVolumeNamespace(self, jail)
	uffdMust(t, err)
	defer ns.Close()
	defer root.Close()
	got, err := ns.Stat()
	uffdMust(t, err)
	want, err := os.Stat("/proc/self/ns/mnt")
	uffdMust(t, err)
	if !os.SameFile(got, want) {
		t.Fatal("pinned a different mount namespace")
	}
	other, err := os.Open(t.TempDir())
	uffdMust(t, err)
	defer other.Close()
	if _, _, err := pinVolumeNamespace(self, other); err == nil {
		t.Fatal("accepted a different jail root")
	}
	self.StartTicks++
	if _, _, err := pinVolumeNamespace(self, jail); err == nil {
		t.Fatal("accepted a recycled PID")
	}
}

func TestLiveVolumeDispatchAndStateGuards(t *testing.T) {
	slots, err := os.Open(t.TempDir())
	uffdMust(t, err)
	defer slots.Close()
	h := authority{slots: slots, config: testDaemonConfig(os.Geteuid()), slotFileCheck: allowSlotFile}
	defer h.closeInotifyLocked()
	s := state{ID: "box", Index: 1, SpawnConfiguration: firecracker.SpawnConfiguration{VolumeSlots: 2, VolumePaths: []string{"/disk"}}}
	uffdMust(t, h.save(s))
	for _, args := range [][]string{nil, {"--id", "box"}, {"--id", "box", "--slot", "-1"}, {"--id", "../box", "--slot", "1"}, {"--id", "box", "--slot", "8"}, {"--id", "box", "--slot", "00"}, {"--id", "box", "--slot", "0", "--read-only"}} {
		if h.runVolDetach(args) == nil || h.runVolAttach(args) == nil {
			t.Fatalf("invalid args: %v", args)
		}
	}
	call := func(verb string, args ...string) error {
		return h.dispatchVerb(t.Context(), h.gid, verb, args, func() ([]byte, error) {
			t.Fatal("live volume CLI unexpectedly read stdin")
			return nil, nil
		}, io.Discard)
	}
	if err := call("vol-attach", "--id", "box", "--slot", "1", "--image", "/image", "--read-only"); err == nil || !strings.Contains(err.Error(), "not started") {
		t.Fatalf("unstarted VM: %v", err)
	}
	s.ExecutionStarted = true
	uffdMust(t, h.save(s))
	if err := call("vol-detach", "--id", "box", "--slot", "2"); err == nil || !strings.Contains(err.Error(), "slot") {
		t.Fatalf("slot beyond template: %v", err)
	}
	for _, tc := range []struct {
		slot int
		path string
	}{{0, "/other"}, {1, "/disk"}} {
		if err := h.attachVolume("box", tc.slot, tc.path); err == nil || !strings.Contains(err.Error(), "already in use") {
			t.Fatalf("image/slot collision: %v", err)
		}
	}
}

func TestLiveVolumeFailedCompensationRetainsCustody(t *testing.T) {
	var saved state
	var released bool
	lost := errors.New("monitor disconnected")
	reset := errors.New("placeholder patch failed")
	limit := &firecracker.TokenBucketLimit{BytesPerSec: 1 << 20}
	err := switchVolume(state{}, 0, "/stage", limit, func(_ context.Context, _, _ string, body any) error {
		args := body.(map[string]any)
		assertMonitorJSON(t, args["rate_limiter"], `{"bandwidth":{"refill_time":1000,"size":1048576},"ops":{"refill_time":0,"size":0}}`)
		if args["path_on_host"] == firecracker.JailVolumePlaceholder(0) {
			return reset
		}
		return lost
	},
		func(attach bool) error { released = !attach; return nil },
		func(s state) error { saved = s; return nil })
	if !errors.Is(err, firecracker.ErrVolumeChangeUnknown) || !errors.Is(err, lost) || !errors.Is(err, reset) || released ||
		!slices.Equal(saved.SpawnConfiguration.VolumePaths, []string{"/stage"}) {
		t.Fatalf("lost custody: %v, unmounted=%v, paths=%v", err, released, saved.SpawnConfiguration.VolumePaths)
	}
}

func TestLiveVolumeFailedRollbackSaveRetainsCustody(t *testing.T) {
	refused := errors.New("PATCH refused")
	writeErr := errors.New("cannot restore slot journal")
	var saved state
	err := switchVolume(state{}, 0, "/stage", nil, func(_ context.Context, _, _ string, body any) error {
		if body.(map[string]any)["path_on_host"] == firecracker.JailVolumeImage(0) {
			return refused
		}
		return nil
	}, func(bool) error { return nil }, func(next state) error {
		if len(next.SpawnConfiguration.VolumePaths) == 0 {
			return writeErr
		}
		saved = next
		return nil
	})
	if !errors.Is(err, refused) || !errors.Is(err, writeErr) || !errors.Is(err, firecracker.ErrVolumeChangeUnknown) ||
		!strings.HasPrefix(err.Error(), firecracker.ErrVolumeChangeUnknown.Error()) ||
		!slices.Equal(saved.SpawnConfiguration.VolumePaths, []string{"/stage"}) {
		t.Fatalf("lost uncertain slot disposition: %v, saved paths %v", err, saved.SpawnConfiguration.VolumePaths)
	}
}

func TestLiveVolumeSwitchRetainsAcquiredFastRefill(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	slow := &firecracker.TokenBucketLimit{BytesPerSec: 8 << 20, OpsPerSec: 80}
	fast := &firecracker.TokenBucketLimit{BytesPerSec: 10 << 20, OpsPerSec: 100}
	workload := &firecracker.TokenBucketLimit{BytesPerSec: 5 << 20, OpsPerSec: 50}
	s := state{Index: 1, ID: "vm", SpawnConfiguration: firecracker.SpawnConfiguration{VolumeSlots: 1, DriveRateLimit: workload}}
	h.config.DriveRateLimit = slow
	s.recordBoot(h.config)
	uffdMust(t, h.save(s))
	const paced = `{"bandwidth":{"refill_time":100,"size":524288},"ops":{"refill_time":100,"size":5}}`
	for _, step := range []struct {
		host *firecracker.TokenBucketLimit
		path string
	}{
		{fast, "/stage"},
		{slow, ""},
		{slow, "/stage"},
	} {
		h.config.DriveRateLimit = step.host
		slot, err := h.load(s.Index)
		uffdMust(t, err)
		var payload any
		err = switchVolume(slot, 0, step.path, slot.driveLimit(h.config), func(_ context.Context, _, _ string, body any) error {
			payload = body.(map[string]any)["rate_limiter"]
			return nil
		}, func(bool) error { return nil }, h.save)
		uffdMust(t, err)
		assertMonitorJSON(t, payload, paced)
	}
}

func TestLiveVolumeDetachPersistsPacingBeforePatch(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	s := state{Index: 1, ID: "vm", SpawnConfiguration: firecracker.SpawnConfiguration{
		VolumeSlots: 1, VolumePaths: []string{"/stage"}, DriveRateLimit: &firecracker.TokenBucketLimit{OpsPerSec: 50},
	}}
	h.config.DriveRateLimit = &firecracker.TokenBucketLimit{OpsPerSec: 80}
	s.recordBoot(h.config)
	uffdMust(t, h.save(s))
	h.config.DriveRateLimit = &firecracker.TokenBucketLimit{OpsPerSec: 100}
	var patches int
	patch := func(_ context.Context, _, _ string, body any) error {
		patches++
		recorded, err := h.load(s.Index)
		uffdMust(t, err)
		if !recorded.DriveFastRefillOps || !slices.Equal(recorded.SpawnConfiguration.VolumePaths, []string{"/stage"}) {
			t.Fatal("PATCH preceded durable pacing or relinquished the occupied volume")
		}
		assertMonitorJSON(t, body.(map[string]any)["rate_limiter"], `{"bandwidth":{"refill_time":0,"size":0},"ops":{"refill_time":100,"size":5}}`)
		return nil
	}
	writeErr, busy := errors.New("save failed"), errors.New("unmount busy")
	unmount := func(bool) error { return busy }
	err := switchVolume(s, 0, "", s.driveLimit(h.config), patch, unmount, func(state) error { return writeErr })
	if !errors.Is(err, writeErr) || patches != 0 {
		t.Fatalf("failed pacing save dispatched detach: patches=%d err=%v", patches, err)
	}
	err = switchVolume(s, 0, "", s.driveLimit(h.config), patch, unmount, h.save)
	if !errors.Is(err, busy) || patches != 1 {
		t.Fatalf("expected failed unmount after PATCH: patches=%d err=%v", patches, err)
	}
	h.config.DriveRateLimit = &firecracker.TokenBucketLimit{OpsPerSec: 80}
	s, err = h.load(s.Index)
	uffdMust(t, err)
	uffdMust(t, switchVolume(s, 0, "", s.driveLimit(h.config), patch, func(bool) error { return nil }, h.save))
	s, err = h.load(s.Index)
	uffdMust(t, err)
	if patches != 2 || !s.DriveFastRefillOps || volumeSlotOccupied(s.SpawnConfiguration.VolumePaths, 0) {
		t.Fatal("retry did not detach with retained fast refill")
	}
}

func TestSwitchVolume(t *testing.T) {
	t.Run("legacy", func(t *testing.T) { testSwitchVolume(t, nil) })
	t.Run("limited", func(t *testing.T) {
		testSwitchVolume(t, &firecracker.TokenBucketLimit{OpsPerSec: 120, OpsBurst: 7})
	})
}

func testSwitchVolume(t *testing.T, limit *firecracker.TokenBucketLimit) {
	fail := errors.New("monitor or mount refused")
	for _, tc := range []struct {
		name, path, failAt, want string
		slot                     int
		initial, final           []string
	}{
		{"attach sparse", "/b", "", "mount save patch:/attachments/vol1", 1, nil, []string{"/volumes/vol0", "/b"}},
		{"fill gap", "/a", "", "mount save patch:/attachments/vol0", 0, []string{"/volumes/vol0", "/b"}, []string{"/a", "/b"}},
		{"detach sparse", "", "", "patch:/volumes/vol0 unmount save", 0, []string{"/a", "/b"}, []string{"/volumes/vol0", "/b"}},
		{"detach last", "", "", "patch:/volumes/vol1 unmount save", 1, []string{"/volumes/vol0", "/b"}, nil},
		{"mount failed", "/a", "mount", "mount", 0, nil, nil},
		{"patch failed", "/a", "patch:/attachments/vol0", "mount save patch:/attachments/vol0 patch:/volumes/vol0 unmount save", 0, nil, nil},
		{"save failed", "/a", "save", "mount save unmount save", 0, nil, nil},
		{"placeholder failed", "", "patch:/volumes/vol0", "patch:/volumes/vol0", 0, []string{"/a"}, []string{"/a"}},
		{"unmount failed", "", "unmount", "patch:/volumes/vol0 unmount", 0, []string{"/a"}, []string{"/a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			step := func(op string) error {
				calls = append(calls, op)
				if op == tc.failAt {
					return fail
				}
				return nil
			}
			s := state{SpawnConfiguration: firecracker.SpawnConfiguration{VolumeSlots: 2, VolumePaths: tc.initial}}
			s.recordBoot(firecracker.JailConfig{DriveRateLimit: limit})
			api := func(_ context.Context, method, path string, body any) error {
				id := fmt.Sprintf("vol%d", tc.slot)
				if method != http.MethodPatch || path != "/drives/"+id {
					t.Fatalf("unexpected drive update %s %s", method, path)
				}
				args, ok := body.(map[string]any)
				if !ok || len(args) != 3 || args["drive_id"] != id {
					t.Fatalf("unexpected drive update %+v", body)
				}
				if limit == nil {
					assertMonitorJSON(t, args["rate_limiter"], resetLimiter)
				} else {
					assertMonitorJSON(t, args["rate_limiter"], `{"bandwidth":{"refill_time":0,"size":0},"ops":{"one_time_burst":7,"refill_time":100,"size":12}}`)
				}
				return step("patch:" + args["path_on_host"].(string))
			}
			err := switchVolume(s, tc.slot, tc.path, limit, api, func(attach bool) error {
				if attach {
					return step("mount")
				}
				return step("unmount")
			}, func(next state) error {
				if err := step("save"); err != nil {
					return err
				}
				s = next
				return nil
			})
			if errors.Is(err, fail) != (tc.failAt != "") || strings.Join(calls, " ") != tc.want || !slices.Equal(s.SpawnConfiguration.VolumePaths, tc.final) {
				t.Fatalf("got %v, %v, %v; want %s, %v", err, calls, s.SpawnConfiguration.VolumePaths, tc.want, tc.final)
			}
		})
	}
}
