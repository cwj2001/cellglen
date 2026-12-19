//go:build fclive

package firecracker_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	fc "github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	if os.Geteuid() == 0 {
		if os.Getenv("FCLIVE_TEST_MOUNT_NS") != "1" {
			cmd := exec.Command(os.Args[0], os.Args[1:]...)
			cmd.Env = append(os.Environ(), "FCLIVE_TEST_MOUNT_NS=1")
			cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				if exit, ok := err.(*exec.ExitError); ok {
					os.Exit(exit.ExitCode())
				}
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			os.Exit(0)
		}
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

func copyAsset(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	closeErr := out.Close()
	if err != nil {
		return err
	}
	return closeErr
}

// The root supervisor creates a completely separate authority and runtime set.
// The actual driver runs as nodeUID and invokes sudo exactly as the node does.
// No installed config, service, existing runtime directory or artifact is changed.
func TestLiveHelperColdBootSnapshotRestore(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("run live fixture supervisor as root via sudo")
	}
	work := os.Getenv("FCLIVE_WORK")
	if !filepath.IsAbs(work) {
		t.Fatal("set FCLIVE_WORK to the worktree's .fcwork directory")
	}
	uid, err := strconv.Atoi(os.Getenv("SUDO_UID"))
	if err != nil || uid <= 0 {
		t.Fatal("non-root SUDO_UID required")
	}
	gid, err := strconv.Atoi(os.Getenv("SUDO_GID"))
	if err != nil || gid <= 0 {
		t.Fatal("non-root SUDO_GID required")
	}
	root := t.TempDir()
	// testing's parent is also root-private; expose traversal only, not listing.
	for _, p := range []string{root, filepath.Dir(root)} {
		if err = os.Chmod(p, 0711); err != nil {
			t.Fatal(err)
		}
	}
	c := fc.JailConfig{UIDBase: 2000000, Slots: 32767, NodeUID: uid, Home: filepath.Join(root, "home"), StateDir: filepath.Join(root, "state"), Firecracker: filepath.Join(root, "firecracker"), Kernel: filepath.Join(root, "kernel"), CgroupRoot: filepath.Join("/sys/fs/cgroup", fmt.Sprintf("cellglen-hh-%d", os.Getpid())), MaxCaptureMiB: 1024, ControlAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	c.Egress = egress.Ceiling{Version: 1, Mode: egress.Deny}
	for _, p := range []string{c.Home, c.StateDir, c.CgroupRoot} {
		if err = os.Mkdir(p, 0711); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		if err := os.Remove(c.CgroupRoot); err != nil {
			t.Error("cgroup cleanup:", err)
		}
	}()
	// Host namespaces see only an empty mountpoint. The writable backing tree
	// stays behind a root-only parent, so the test cannot expose a suid alias.
	backing := filepath.Join(t.TempDir(), "state")
	if err = os.Mkdir(backing, 0711); err != nil {
		t.Fatal(err)
	}
	if err = unix.Mount(backing, c.StateDir, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Unmount(c.StateDir, 0); err != nil {
			t.Error("state mount cleanup:", err)
		}
	}()
	if err = unix.Mount("", c.StateDir, "", unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
	if err = unix.Mount("", c.StateDir, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_NOSUID|unix.MS_NOEXEC, ""); err != nil {
		t.Fatal(err)
	}
	if err = os.Chown(c.Home, uid, gid); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(c.Home, 0700); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(work, "artifacts", "release-v1.17.0-x86_64", "firecracker-v1.17.0-x86_64")
	for src, dst := range map[string]string{binary: c.Firecracker, filepath.Join(work, "artifacts", "vmlinux"): c.Kernel} {
		if err = copyAsset(src, dst, 0755); err != nil {
			t.Fatal(err)
		}
	}
	config := filepath.Join(root, "config.json")
	b, _ := json.Marshal(c)
	if err = os.WriteFile(config, b, 0644); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(root, "vmm-helper")
	_, source, _, _ := runtime.Caller(0)
	repo := filepath.Clean(filepath.Join(filepath.Dir(source), "../../.."))
	build := exec.Command("go", "build", "-buildvcs=false", "-ldflags", "-X github.com/cwj2001/cellglen/internal/vmm/firecracker.JailConfigPath="+config, "-o", helper, "./cmd/vmm-helper")
	build.Dir = repo
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build test-only helper: %v: %s", err, out)
	}
	disk := filepath.Join(root, "rootfs.ext4")
	if out, err := exec.Command("cp", "--reflink=auto", "--sparse=always", "--", filepath.Join(work, "template", "rootfs.ext4"), disk).CombinedOutput(); err != nil {
		t.Fatalf("fixture disk: %v: %s", err, out)
	}
	if err = os.Chmod(disk, 0644); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(root, "live-test")
	if err = copyAsset(executable, child, 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(child, "-test.run=^TestLiveHelperChild$", "-test.v")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	cmd.Env = append(os.Environ(), "FCLIVE_CHILD=1", "FCLIVE_CONFIG="+config, "FCLIVE_HELPER="+helper, "FCLIVE_DISK="+disk)
	var nodeOutput bytes.Buffer
	cmd.Stdout, cmd.Stderr = &nodeOutput, &nodeOutput
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	nodeDone := make(chan error, 1)
	go func() { nodeDone <- cmd.Wait() }()
	id := fmt.Sprintf("hh-live-%d", cmd.Process.Pid)
	slot := 32000 + cmd.Process.Pid%700
	slotUID := c.UIDBase + slot
	runDir := filepath.Join(c.StateDir, "vms", id, "root", "run")
	ready := false
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		select {
		case e := <-nodeDone:
			t.Fatalf("node exited before payload fixture: %v\n%s", e, nodeOutput.String())
		default:
		}
		var st syscall.Stat_t
		if syscall.Stat(runDir, &st) == nil && int(st.Uid) == slotUID {
			ready = true
			break
		}
	}
	if !ready {
		err = <-nodeDone
		t.Fatalf("slot run directory did not appear: %v\n%s", err, nodeOutput.String())
	}
	writer := exec.Command(child, "-test.run=^TestLiveSlotPayloadWriter$", "-test.v")
	writer.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(slotUID), Gid: uint32(slotUID)}}
	writer.Env = append(os.Environ(), "FCLIVE_SLOT_PAYLOAD_DIR="+runDir, "FCLIVE_SLOT_UID="+strconv.Itoa(slotUID))
	writerOut, writerErr := writer.CombinedOutput()
	err = <-nodeDone
	t.Logf("slot-UID payload fixture:\n%s\nnode-UID driver smoke:\n%s", writerOut, nodeOutput.String())
	if writerErr != nil {
		t.Fatal("slot payload fixture:", writerErr)
	}
	if err != nil {
		t.Fatal(err)
	}
}
func TestLiveHelperChild(t *testing.T) {
	if os.Getenv("FCLIVE_CHILD") != "1" {
		t.Skip("internal node-UID smoke child")
	}
	fc.JailConfigPath = os.Getenv("FCLIVE_CONFIG")
	c, err := fc.LoadJailConfig(fc.JailConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	d := fc.Driver{Root: c.Home, Helper: os.Getenv("FCLIVE_HELPER")}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	id := fmt.Sprintf("hh-live-%d", os.Getpid())
	slot := 32000 + os.Getpid()%700
	call := func(verb string, args ...string) ([]byte, error) {
		a := append([]string{"-n", d.Helper, verb, "--id", id, "--slot", strconv.Itoa(slot)}, args...)
		out, e := exec.CommandContext(ctx, "sudo", a...).CombinedOutput()
		if e != nil {
			return nil, fmt.Errorf("%s: %w: %s", verb, e, out)
		}
		return out, nil
	}
	networkPlan, err := fc.PrepareNetwork(ctx, d.Helper, id, slot, fc.NetworkRequest{})
	if err != nil {
		t.Fatal(err)
	}
	applied, err := fc.ApplyNetwork(ctx, d.Helper, id, slot, networkPlan, []uint16{49983})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.Kill(context.Background(), id); err != nil {
			t.Error(err)
		}
		if _, err := call("net-down"); err != nil {
			t.Error(err)
		}
		if _, err := os.Stat(filepath.Join(c.StateDir, "vms", id)); !os.IsNotExist(err) {
			t.Errorf("VM state survived clean: %v", err)
		}
		if _, err := os.Stat(fmt.Sprintf("/run/netns/cgvm-%d", slot)); !os.IsNotExist(err) {
			t.Errorf("namespace survived net-down: %v", err)
		}
	}()
	network := fc.Network{Namespace: applied.Namespace, TapName: applied.Tap, GuestMAC: applied.GuestMAC}
	machine := fc.Machine{VCPUs: 1, MemoryMiB: 512, VolumeSlots: 2, Balloon: &fc.BalloonConfig{DeflateOnOOM: true, StatsPollingIntervalS: 2}}
	run, err := d.Boot(ctx, id, machine, os.Getenv("FCLIVE_DISK"), network, fc.Placement{}, "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/init.sh quiet")
	if err != nil {
		serial, _ := os.ReadFile(filepath.Join(c.StateDir, "vms", id, "serial.log"))
		t.Fatalf("cold boot: %v\n%s", err, serial)
	}
	t.Logf("net-up; cold boot pid=%d start=%d", run.PID, run.StartTicks)
	processStatus, e := os.ReadFile(fmt.Sprintf("/proc/%d/status", run.PID))
	if e != nil {
		t.Fatal(e)
	}
	slotUID := c.UIDBase + slot
	if !strings.Contains(string(processStatus), fmt.Sprintf("Uid:\t%d\t%d\t%d\t%d", slotUID, slotUID, slotUID, slotUID)) {
		t.Fatal("VMM did not drop to configured slot UID")
	}
	var diskStat syscall.Stat_t
	if e = syscall.Stat(filepath.Join(c.Home, "vms", id, "rootfs.ext4"), &diskStat); e != nil {
		t.Fatal(e)
	}
	if int(diskStat.Uid) != c.NodeUID || int(diskStat.Gid) != slotUID || diskStat.Mode&07777 != 0660 {
		t.Fatalf("running disk must be node-owned, slot-group writable: uid=%d gid=%d mode=%o", diskStat.Uid, diskStat.Gid, diskStat.Mode&07777)
	}
	membership, e := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", run.PID))
	if e != nil || strings.TrimSpace(string(membership)) != "0::"+strings.TrimPrefix(c.CgroupRoot, "/sys/fs/cgroup") {
		t.Fatalf("VMM escaped configured cgroup: %s %v", membership, e)
	}
	if state, e := d.State(ctx, id); e != nil || state != "Running" {
		t.Fatalf("cold VMM state: %s %v", state, e)
	}
	waitHealth(t, ctx, slot)
	assertLiveDevices(t, ctx, c.StateDir, id, fc.JailVolumePlaceholder(0))
	status, alive, err := d.Alive(id)
	if err != nil || !alive || status != run {
		t.Fatalf("status: %+v %v %v", status, alive, err)
	}
	// The creator runs as the slot UID; this node process has no privilege
	// grant and must never be able to execute its setuid/setgid host alias.
	payload := filepath.Join(c.StateDir, "vms", id, "root", "run", "slot-payload")
	var payloadStat syscall.Stat_t
	found := false
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if syscall.Stat(payload, &payloadStat) == nil && payloadStat.Mode&06777 == 06755 {
			found = true
			break
		}
	}
	if !found || int(payloadStat.Uid) != slotUID || int(payloadStat.Gid) != slotUID {
		t.Fatalf("invalid slot-owned setuid payload: %+v", payloadStat)
	}
	if out, e := exec.Command(payload).CombinedOutput(); !errors.Is(e, syscall.EACCES) {
		t.Fatalf("slot setuid payload executed through host alias: %q %v", out, e)
	}
	if e := os.Link(payload, filepath.Join(c.Home, "escaped-slot-payload")); e == nil {
		t.Fatal("slot setuid payload was hardlinked into node Home")
	}
	t.Log("slot-owned 06755 payload: node exec denied with EACCES; hardlink into Home denied")
	if err = d.Pause(ctx, id); err != nil {
		t.Fatal(err)
	}
	capture := filepath.Join(c.Home, "snapshots", "capture")
	if err = os.MkdirAll(capture, 0700); err != nil {
		t.Fatal(err)
	}
	if err = d.CreateSnapshot(ctx, id, capture); err != nil {
		t.Fatal(err)
	}
	saved := filepath.Join(capture, "rootfs.ext4")
	if out, err := exec.Command("cp", "--reflink=auto", "--sparse=always", "--", filepath.Join(c.Home, "vms", id, "rootfs.ext4"), saved).CombinedOutput(); err != nil {
		t.Fatalf("save disk: %v: %s", err, out)
	}
	if err = d.Kill(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, alive, err = fc.ProcessIdentity(run.PID); err != nil || alive {
		t.Fatalf("cold VMM survived kill: %v %v", alive, err)
	}
	// This image is outside the VMM directory and inaccessible from inside
	// the jail without the real helper's pinned mount.
	volumePath := filepath.Join(c.Home, "attached.ext4")
	volume, err := os.OpenFile(volumePath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(volume.Truncate(2<<20), volume.Close()); err != nil {
		t.Fatal(err)
	}
	restored, err := d.Restore(ctx, id, fc.Snapshot{
		Mem: filepath.Join(capture, "snapshot.mem"), State: filepath.Join(capture, "snapshot.state"),
		VolumeSlots: machine.VolumeSlots, VolumePaths: []string{volumePath},
	}, saved, network, fc.Placement{})
	if err != nil {
		t.Fatal(err)
	}
	waitHealth(t, ctx, slot)
	assertLiveDevices(t, ctx, c.StateDir, id, fc.JailVolumeImage(0))
	t.Logf("pause; snapshot; adopt; kill; clean; restore pid=%d start=%d; health; deferred kill/clean/net-down", restored.PID, restored.StartTicks)
}

func assertLiveDevices(t *testing.T, ctx context.Context, state, id, volumePath string) {
	t.Helper()
	fd, err := unix.Open(filepath.Join(state, "vms", id, "root", "run"), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", fmt.Sprintf("/proc/self/fd/%d/api.sock", fd))
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://firecracker/vm/config", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var config struct {
		Drives []struct {
			ID       string `json:"drive_id"`
			Path     string `json:"path_on_host"`
			ReadOnly bool   `json:"is_read_only"`
		} `json:"drives"`
		Balloon *fc.BalloonConfig `json:"balloon"`
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get Firecracker configuration: %s", resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(&config); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"vol0": volumePath, "vol1": fc.JailVolumePlaceholder(1)}
	for _, disk := range config.Drives {
		if path, ok := want[disk.ID]; ok && disk.Path == path && !disk.ReadOnly {
			delete(want, disk.ID)
		}
	}
	if len(want) != 0 || config.Balloon == nil || !config.Balloon.DeflateOnOOM || config.Balloon.StatsPollingIntervalS != 2 {
		t.Fatalf("unexpected live Firecracker drives=%+v balloon=%+v", config.Drives, config.Balloon)
	}
}

func waitHealth(t *testing.T, ctx context.Context, slot int) {
	t.Helper()
	peer, err := fc.SlotPeerAddr(slot)
	if err != nil {
		t.Fatal(err)
	}
	tr := fc.NewSlotPeerHTTPTransport()
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: time.Second}
	health := fmt.Sprintf("http://%s/health", netip.AddrPortFrom(peer, 49983))
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(ctx, "GET", health, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 204 {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("envd health deadline")
}

func TestLiveSlotPayloadWriter(t *testing.T) {
	dir := os.Getenv("FCLIVE_SLOT_PAYLOAD_DIR")
	if dir == "" {
		t.Skip("internal slot-UID payload fixture")
	}
	uid, err := strconv.Atoi(os.Getenv("FCLIVE_SLOT_UID"))
	if err != nil || uid <= 0 || uid != os.Geteuid() {
		t.Fatal("payload fixture must run as configured slot UID")
	}
	payload := filepath.Join(dir, "slot-payload")
	if err = copyAsset("/usr/bin/id", payload, 0755); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(payload, 0755|os.ModeSetuid|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
}
