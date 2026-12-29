package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func init() {
	if os.Getenv("HELPER_TEST_EXIT_LEADER") != "1" {
		return
	}
	runtime.LockOSThread()
	go func() {
		time.Sleep(30 * time.Second)
		os.Exit(2)
	}()
	unix.RawSyscall(unix.SYS_EXIT, 0, 0, 0)
	panic("thread exit returned")
}

func TestHelperRetainsCustodyWithExitedLeader(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "HELPER_TEST_EXIT_LEADER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	deadline := time.Now().Add(5 * time.Second)
	for {
		stat, err := os.ReadFile("/proc/" + strconv.Itoa(cmd.Process.Pid) + "/stat")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))[0] == "Z" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("initial thread did not exit")
		}
		time.Sleep(time.Millisecond)
	}
	r, _, err := firecracker.ProcessIdentity(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if alive, err := live(r); err != nil || !alive {
		t.Fatalf("worker thread lost custody: alive=%v err=%v", alive, err)
	}
	s := state{ID: "vm", Index: 3, VMM: r}
	if err := requireDead(s); err == nil {
		t.Fatal("authorized teardown while worker thread survives")
	}
	if err := firecracker.KillIdentity(r); err != nil {
		t.Fatal(err)
	}
	if err := requireDead(s); err != nil {
		t.Fatal("whole-group exit did not authorize teardown:", err)
	}
}

func TestAirGappedHelperCustodyThroughKillAndClean(t *testing.T) {
	dir := shortSocketDir(t)
	vms, err := os.Open(dir)
	uffdMust(t, err)
	defer vms.Close()
	slotDir := filepath.Join(dir, "slots")
	uffdMust(t, os.Mkdir(slotDir, 0700))
	slots, err := os.Open(slotDir)
	uffdMust(t, err)
	defer slots.Close()
	h := authority{config: testDaemonConfig(os.Geteuid()), slots: slots, vms: vms, slotFileCheck: allowSlotFile}
	t.Cleanup(h.closeInotifyLocked)
	dispatch := func(verb string, out io.Writer, data string, args ...string) error {
		return h.dispatchVerb(context.Background(), os.Getegid(), verb, args, func() ([]byte, error) { return []byte(data), nil }, out)
	}
	const config = `{"vcpus":1,"memoryMiB":64,"vsock":{"guest_cid":3,"uds_path":"/vsock/vsock.sock"}}`
	if err := dispatch("spawn", io.Discard, config, "--id", "owned", "--no-nic"); err == nil {
		t.Fatal("spawn without exact slot was authorized")
	}
	for _, bad := range []string{
		`{"vcpus":1,"memoryMiB":64}`,
		strings.Replace(config, `"guest_cid":3`, `"guest_cid":4`, 1),
		strings.Replace(config, `vsock.sock`, `other.sock`, 1),
	} {
		if err := dispatch("spawn", io.Discard, bad, "--id", "owned", "--slot", "1", "--no-nic"); err == nil || !strings.Contains(err.Error(), "guest CID 3") {
			t.Fatalf("invalid air-gapped configuration dispatched: %v", err)
		}
	}
	cmd := exec.Command("/bin/sleep", "10")
	uffdMust(t, cmd.Start())
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	run, alive, err := firecracker.ProcessIdentity(cmd.Process.Pid)
	if err != nil || !alive {
		t.Fatalf("fixture process unavailable: %v", err)
	}
	cfg, err := firecracker.DecodeSpawnConfiguration([]byte(config))
	uffdMust(t, err)
	unlock, err := h.lockSlot(1)
	uffdMust(t, err)
	err = h.reserveSlot(state{ID: "owned", Index: 1, AirGapped: true, SpawnConfiguration: cfg, VMM: run, ExecutionStarted: true})
	unlock()
	uffdMust(t, err)
	runPath := filepath.Join(dir, "owned/root/run")
	uffdMust(t, os.MkdirAll(runPath, 0700))
	listener, err := net.Listen("unix", filepath.Join(runPath, "api.sock"))
	uffdMust(t, err)
	resumed := make(chan string, 1)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != "PATCH" || r.URL.Path != "/vm" || string(body) != `{"state":"Resumed"}` {
			t.Errorf("unexpected air-gapped resume: %s %s %s (%v)", r.Method, r.URL.Path, body, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case resumed <- r.URL.Path:
		default:
			t.Error("guest was resumed twice")
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	defer server.Close()
	go func() { _ = server.Serve(listener) }()
	owned := []string{"--id", "owned", "--slot", "1"}
	legacy := state{ID: "owned", Index: 1, VMM: run, ExecutionStarted: true}
	if err := h.resume(t.Context(), legacy); err == nil || !strings.Contains(err.Error(), "network policy receipt missing") {
		t.Fatalf("legacy resume bypassed installed network receipt: %v", err)
	}
	uffdMust(t, dispatch("resume", io.Discard, "", owned...))
	select {
	case <-resumed:
	default:
		t.Fatal("resume did not reach the jailed monitor")
	}
	h.telemetry = new(daemonTelemetry)
	if err := dispatch("spawn", io.Discard, config, "--id", "foreign", "--slot", "1", "--no-nic"); err == nil || !strings.Contains(err.Error(), "already reserved") {
		t.Fatalf("air-gapped spawn took occupied slot: %v", err)
	}
	requireHelperStats(t, &h, firecracker.HelperStats{Prepare: 1, PrepareErrors: 1, ActiveSlots: 1})
	unlock, err = h.lockSlot(2)
	uffdMust(t, err)
	err = h.reserveSlot(state{ID: "owned", Index: 2})
	unlock()
	if err == nil || !strings.Contains(err.Error(), "already owns a slot") {
		t.Fatalf("same VM ID acquired a second slot: %v", err)
	}
	for _, verb := range []string{"clean", "net-down", "net-inspect"} {
		if err := dispatch(verb, io.Discard, "", owned...); err == nil {
			t.Fatalf("%s unexpectedly succeeded for running air-gapped VM", verb)
		}
	}

	var out bytes.Buffer
	uffdMust(t, dispatch("list", &out, ""))
	var entries []firecracker.ListEntry
	uffdMust(t, json.Unmarshal(out.Bytes(), &entries))
	if len(entries) != 1 || entries[0].Run != run || !entries[0].Alive || entries[0].Slot != 1 || entries[0].Namespace != "" {
		t.Fatalf("unexpected air-gapped custody: %+v", entries)
	}
	uffdMust(t, dispatch("kill", io.Discard, "", owned...))
	out.Reset()
	uffdMust(t, dispatch("status", &out, "", "--id", "owned"))
	var status firecracker.Status
	uffdMust(t, json.Unmarshal(out.Bytes(), &status))
	if status.Alive || status.Slot != 1 || status.Run != run {
		t.Fatalf("kill discarded custody before clean: %+v", status)
	}
	before := h.telemetry.teardown.Load()
	uffdMust(t, dispatch("clean", io.Discard, "", owned...))
	requireHelperStats(t, &h, firecracker.HelperStats{Prepare: 1, PrepareErrors: 1, Teardown: before + 1, TeardownErrors: before})
	out.Reset()
	uffdMust(t, dispatch("status", &out, "", "--id", "owned"))
	status = firecracker.Status{}
	uffdMust(t, json.Unmarshal(out.Bytes(), &status))
	if status.Slot != 0 {
		t.Fatalf("clean retained air-gapped root reservation: %+v", status)
	}
	if _, err := os.Stat(filepath.Join(dir, "owned")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("clean did not remove jail: %v", err)
	}
	unlock, err = h.lockSlot(1)
	uffdMust(t, err)
	err = h.reserveSlot(state{ID: "replacement", Index: 1})
	unlock()
	uffdMust(t, err)
	uffdMust(t, dispatch("clean", io.Discard, "", "--id", "replacement", "--slot", "1"))
	if _, err := h.recordFor("replacement", 1); err != nil {
		t.Fatalf("legacy clean released custody owned by net-down: %v", err)
	}
}

func TestRewindRequiresDeadMatchingSlotAndPreservesRootCustody(t *testing.T) {
	for _, mode := range []string{"network", "vsock"} {
		t.Run(mode, func(t *testing.T) {
			h, _ := slotNetworkFixture(t)
			var err error
			h.vms, err = os.Open(t.TempDir())
			uffdMust(t, err)
			h.home, err = os.Open(t.TempDir())
			uffdMust(t, err)
			id := "rewinding"
			vm, err := h.newVM(id)
			uffdMust(t, err)
			vm.Close()
			s := state{ID: id, Index: 1, AirGapped: mode == "vsock"}
			if s.AirGapped {
				s.SpawnConfiguration.Vsock = &firecracker.VsockConfig{GuestCID: 3, UDSPath: firecracker.JailVsockSock}
				uffdMust(t, h.reserveSlot(s))
			} else {
				uffdMust(t, upSlot(h, id, slotPlan(t, h), io.Discard))
				s, err = h.recordFor(id, 1)
				uffdMust(t, err)
			}
			s.ExecutionStarted = true
			s.VMM, _, err = firecracker.ProcessIdentity(os.Getpid())
			uffdMust(t, err)
			uffdMust(t, h.save(s))
			rewind := spawnSpec{ID: id, Index: 1, AirGapped: s.AirGapped, Rewind: true, Snapshot: "step", Configuration: s.SpawnConfiguration}
			unlock, err := h.lockSlot(1)
			uffdMust(t, err)
			defer unlock()
			if err := h.spawn(h.gid, rewind, io.Discard); err == nil || !strings.Contains(err.Error(), "still live") {
				t.Fatalf("live replacement was not fenced: %v", err)
			}
			if err := h.removeDeadJail(s); err == nil {
				t.Fatal("removed live jail")
			}
			// A stale start time proves the original run ended, without
			// signaling any process or depending on PID allocation.
			s.VMM.StartTicks++
			uffdMust(t, h.save(s))
			for _, change := range []func(*spawnSpec){
				func(r *spawnSpec) { r.ID = "foreign" },
				func(r *spawnSpec) { r.Snapshot = "" },
				func(r *spawnSpec) { r.Index = 0 },
				func(r *spawnSpec) { r.AirGapped = !r.AirGapped },
			} {
				bad := rewind
				change(&bad)
				if err := h.spawn(h.gid, bad, io.Discard); err == nil || errors.Is(err, os.ErrNotExist) {
					t.Fatalf("wrong replacement reached input lookup: %+v: %v", bad, err)
				}
			}
			// A matching request reaches the intentionally absent node disk.
			if err := h.spawn(h.gid, rewind, io.Discard); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("matching replacement rejected before input lookup: %v", err)
			}
			if _, err := os.Stat(filepath.Join(h.vms.Name(), id)); err != nil {
				t.Fatal("preflight removed the original jail:", err)
			}
			uffdMust(t, h.removeDeadJail(s))
			vm, err = h.newVM(id)
			uffdMust(t, err)
			vm.Close()
			owned, err := h.recordFor(id, 1)
			uffdMust(t, err)
			if owned.VMM != s.VMM || owned.AirGapped != s.AirGapped || owned.Receipt != s.Receipt {
				t.Fatalf("dead jail cleanup changed custody: %+v", owned)
			}
			if err := h.reserveSlot(state{ID: "foreign", Index: 1}); err == nil {
				t.Fatal("replacement opened a slot reassignment window")
			}
		})
	}
}

func TestSlotSpawnConfigurationStrictDecode(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	path := filepath.Join(h.slots.Name(), stateName(1))
	for _, tc := range []struct {
		name, fields string
		ops          uint64
		wantErr      bool
	}{
		{name: "omitted and legacy fields", fields: `,"retiredField":{"opaque":true},"restore":null`},
		{name: "empty", fields: `,"spawnConfiguration":{}`},
		{name: "resolved limits", fields: `,"spawnConfiguration":{"driveRateLimit":{"opsPerSec":50,"fastRefillOps":true}}`, ops: 50},
		{name: "null configuration", fields: `,"spawnConfiguration":null`, wantErr: true},
		{name: "duplicate configuration", fields: `,"spawnConfiguration":{},"spawnConfiguration":{}`, wantErr: true},
		{name: "case-folded duplicate configuration", fields: `,"spawnConfiguration":{},"SpawnConfiguration":{}`, wantErr: true},
		{name: "null drive limit", fields: `,"spawnConfiguration":{"driveRateLimit":null}`, wantErr: true},
		{name: "null network limit", fields: `,"spawnConfiguration":{"networkRateLimit":null}`, wantErr: true},
		{name: "duplicate drive limit", fields: `,"spawnConfiguration":{"driveRateLimit":{"opsPerSec":50},"driveRateLimit":{"opsPerSec":60}}`, wantErr: true},
		{name: "duplicate ops rate", fields: `,"spawnConfiguration":{"driveRateLimit":{"opsPerSec":50,"opsPerSec":60}}`, wantErr: true},
		{name: "duplicate NIC direction", fields: `,"spawnConfiguration":{"networkRateLimit":{"tx":{"opsPerSec":50},"tx":{"opsPerSec":60}}}`, wantErr: true},
		{name: "null NIC direction", fields: `,"spawnConfiguration":{"networkRateLimit":{"rx":{"opsPerSec":50},"tx":null}}`, wantErr: true},
		{name: "transient rewind input", fields: `,"spawnConfiguration":{"requestedConnLimit":{"newConnsPerSecond":10}}`, wantErr: true},
		{name: "unknown configuration field", fields: `,"spawnConfiguration":{"unknown":42}`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uffdMust(t, os.WriteFile(path, []byte(`{"id":"vm","slot":1`+tc.fields+`}`), 0600))
			s, err := h.loadSlot(1, nil)
			if (err != nil) != tc.wantErr {
				t.Fatalf("slot decode error = %v, want error %t", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			got := s.SpawnConfiguration.DriveRateLimit
			if tc.ops == 0 && got != nil || tc.ops != 0 && (got == nil || got.OpsPerSec != tc.ops || !got.FastRefillOps) {
				t.Fatalf("recorded drive limiter = %+v, want %d ops/s with its fast refill constraint if enabled", got, tc.ops)
			}
		})
	}
}

func TestHelperRejectsForeignSudoUID(t *testing.T) {
	t.Setenv("SUDO_UID", "1005")
	t.Setenv("SUDO_GID", "1004")
	if _, _, err := nodeIDs(firecracker.JailConfig{NodeUID: 1004}); err == nil {
		t.Fatal("foreign SUDO_UID accepted")
	}
	t.Setenv("SUDO_UID", "1004")
	if _, _, err := nodeIDs(firecracker.JailConfig{NodeUID: 1004}); err != nil {
		t.Fatal(err)
	}
}
func TestHelperRejectsInvalidIdentifiers(t *testing.T) {
	for _, id := range []string{"", "../foreign", "a/b", "a b", "-bad", string(make([]byte, 65))} {
		if identifier.MatchString(id) {
			t.Fatalf("accepted %q", id)
		}
	}
	for _, id := range []string{"vm", "A_1-z"} {
		if !identifier.MatchString(id) {
			t.Fatalf("rejected %q", id)
		}
	}
}

func TestHelperCanonicalTemplateSnapshotIdentifier(t *testing.T) {
	slots, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer slots.Close()
	previous := current
	current = &authority{slots: slots}
	t.Cleanup(func() { current = previous })
	canonical := "template-" + strings.Repeat("a", 64)
	for _, snapshot := range []string{"capture", canonical} {
		// A valid identifier reaches the missing slot record, never a native
		// effect. This exercises spawn's own validation, not a duplicate regex.
		if err := spawn(spawnSpec{ID: "vm", Index: 1, Snapshot: snapshot}); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("supported snapshot rejected before record lookup: %q: %v", snapshot, err)
		}
		if err := adopt(state{ID: "vm"}, snapshot); err == nil || !strings.Contains(err.Error(), "network slot outside") {
			t.Fatalf("supported adoption snapshot rejected before slot validation: %q: %v", snapshot, err)
		}
	}
	if err := spawn(spawnSpec{ID: canonical, Index: 1, Snapshot: "capture"}); err == nil || !strings.Contains(err.Error(), "invalid id") {
		t.Fatalf("snapshot exception broadened native ID grammar: %v", err)
	}
	for _, snapshot := range []string{
		strings.Repeat("a", 65), "template-" + strings.Repeat("a", 63),
		"template-" + strings.Repeat("a", 65), "template-" + strings.Repeat("A", 64),
		"template-" + strings.Repeat("g", 64), "../" + canonical, canonical + "/foreign",
	} {
		if err := spawn(spawnSpec{ID: "vm", Index: 1, Snapshot: snapshot}); err == nil || !strings.Contains(err.Error(), "invalid id or snapshot") {
			t.Fatalf("unsupported snapshot reached authority lookup: %q: %v", snapshot, err)
		}
		if err := adopt(state{ID: "vm"}, snapshot); err == nil || err.Error() != "invalid snapshot" {
			t.Fatalf("unsupported adoption snapshot reached authority lookup: %q: %v", snapshot, err)
		}
	}
}
func TestHelperRejectsUnsafeInputs(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("input ownership checks require root")
	}
	for _, attack := range []string{"disk-symlink", "restore-symlink", "intermediate-symlink", "disk-hardlink", "restore-hardlink", "restore-writable", "foreign-owner"} {
		t.Run(attack, func(t *testing.T) {
			h := helperFixture(t)
			name := "vms/vm/rootfs.ext4"
			restore := false
			if attack == "restore-symlink" || attack == "restore-hardlink" || attack == "restore-writable" {
				name = "snapshots/capture/snapshot.mem"
				restore = true
			}
			p := nodeFile(t, h, name)
			switch attack {
			case "disk-symlink", "restore-symlink":
				if err := os.Rename(p, p+"-target"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(p+"-target", p); err != nil {
					t.Fatal(err)
				}
			case "intermediate-symlink":
				parent := filepath.Dir(p)
				if err := os.Rename(parent, parent+"-target"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(parent+"-target", parent); err != nil {
					t.Fatal(err)
				}
			case "disk-hardlink", "restore-hardlink":
				if err := os.Link(p, p+"-link"); err != nil {
					t.Fatal(err)
				}
			case "restore-writable":
				if err := os.Chmod(p, 0666); err != nil {
					t.Fatal(err)
				}
			case "foreign-owner":
				if err := os.Chown(p, 1005, 1005); err != nil {
					t.Fatal(err)
				}
			}
			f, err := input(name, restore)
			if f != nil {
				f.Close()
			}
			if err == nil {
				t.Fatal("unsafe input accepted")
			}
		})
	}
}
func TestHelperUsesPinnedInput(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("input ownership checks require root")
	}
	h := helperFixture(t)
	name := "vms/vm/rootfs.ext4"
	p := nodeFile(t, h, name)
	f, err := input(name, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = os.Rename(p, p+"-pinned"); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(h.config.Kernel, p); err != nil {
		t.Fatal(err)
	}
	if err = setOwnerMode(f, 2000003, 1004, 0660); err != nil {
		t.Fatal(err)
	}
	if owner(t, h.config.Kernel) != 0 || owner(t, p+"-pinned") != 2000003 {
		t.Fatal("ownership followed replacement")
	}
}
func TestHelperRefusesExistingVMDirectory(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("state ownership checks require root")
	}
	h := helperFixture(t)
	vm, err := newVM("vm")
	if err != nil {
		t.Fatal(err)
	}
	vm.Close()
	sentinel := filepath.Join(h.config.StateDir, "vms", "vm", "keep")
	if err = os.WriteFile(sentinel, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if f, err := newVM("vm"); err == nil {
		f.Close()
		t.Fatal("accepted existing VM state directory")
	}
	if _, err = os.Stat(sentinel); err != nil {
		t.Fatal(err)
	}
}
func TestHelperSlotCustody(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("slot ownership checks require root")
	}
	h := helperFixture(t)
	c := exec.Command("/usr/bin/sleep", "60")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
	r, _, err := firecracker.ProcessIdentity(c.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if err = save(state{ID: "vm", Index: 3, VMM: r}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"foreign", "unknown"} {
		for _, verb := range []string{"kill", "clean", "net-down", "spawn"} {
			invoked := false
			err = withID(id, 3, func(s state) error {
				invoked = true
				switch verb {
				case "kill":
					return firecracker.KillIdentity(s.VMM)
				case "clean":
					return clean(s)
				case "net-down":
					return down(s.ID, s.Index)
				case "spawn":
					return spawn(spawnSpec{ID: id, Index: 3})
				}
				return nil
			})
			if err == nil || invoked {
				t.Fatalf("%s %s crossed foreign slot", verb, id)
			}
		}
		if err = withID(id, 0, func(state) error { return nil }); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unknown id was found: %v", err)
		}
	}
	if _, alive, _ := firecracker.ProcessIdentity(r.PID); !alive {
		t.Fatal("foreign process was signaled")
	}
	s, err := load(3)
	if err != nil {
		t.Fatal(err)
	}
	if err = clean(s); err == nil {
		t.Fatal("clean accepted live VMM")
	}
	if err = down("vm", 3); err == nil {
		t.Fatal("net-down accepted live VMM")
	}
	if err = spawn(spawnSpec{ID: "vm", Index: 3}); err == nil {
		t.Fatal("spawn accepted live VMM")
	}
	if err = withID("vm", 3, func(s state) error { return firecracker.KillIdentity(s.VMM) }); err != nil {
		t.Fatal(err)
	}
	if alive, err := live(r); err != nil || alive {
		t.Fatalf("recorded VMM survived: %v %v", alive, err)
	}
	if _, err = os.Stat(filepath.Join(h.config.StateDir, "slots", "3.json")); err != nil {
		t.Fatal("kill lost custody record", err)
	}
}
func TestHelperCleanRetiresLegacyProxyAndMemoryMarker(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	dir := t.TempDir()
	var err error
	h.vms, err = os.Open(dir)
	uffdMust(t, err)
	uffdMust(t, os.Mkdir(filepath.Join(dir, "vm"), 0700))
	marker := filepath.Join(dir, "vm", "shared-memfd")
	uffdMust(t, os.WriteFile(marker, nil, 0600))
	proxy := exec.Command("/bin/sleep", "30")
	uffdMust(t, proxy.Start())
	defer func() { _ = proxy.Process.Kill(); _ = proxy.Wait() }()
	run, alive, err := firecracker.ProcessIdentity(proxy.Process.Pid)
	if err != nil || !alive {
		t.Fatalf("legacy proxy fixture unavailable: %v", err)
	}
	uffdMust(t, h.save(state{ID: "vm", Index: 1, SnapshotID: "snap", UFFD: true, Proxy: run}))
	uffdMust(t, h.dispatchVerb(t.Context(), h.gid, "clean", []string{"--id", "vm", "--slot", "1"}, nil, io.Discard))
	if alive, err := live(run); err != nil || alive {
		t.Fatalf("clean retained legacy proxy: alive=%t err=%v", alive, err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("clean retained legacy marker: %v", err)
	}
	if _, err := h.recordFor("vm", 1); err != nil {
		t.Fatalf("clean released custody owned by net-down: %v", err)
	}
}

func TestHelperNetDownReapsLegacyProxy(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	const id = "vm"
	uffdMust(t, upSlot(h, id, slotPlan(t, h), io.Discard))
	s, err := h.load(1)
	uffdMust(t, err)
	cmd := exec.Command("/bin/sleep", "30")
	uffdMust(t, cmd.Start())
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	run, alive, err := firecracker.ProcessIdentity(cmd.Process.Pid)
	if err != nil || !alive {
		t.Fatalf("legacy proxy fixture process unavailable: %v", err)
	}
	s.Proxy = run
	uffdMust(t, h.save(s))
	uffdMust(t, downSlot(h, id))
	if alive, err := live(run); err != nil || alive {
		t.Fatalf("legacy proxy survived network teardown: alive=%t err=%v", alive, err)
	}
}

func TestHelperCleanDoesNotFollowSymlinks(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("state ownership checks require root")
	}
	h := helperFixture(t)
	outside := t.TempDir()
	sentinel := filepath.Join(outside, "keep")
	if err := os.WriteFile(sentinel, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	vm, err := newVM("vm")
	if err != nil {
		t.Fatal(err)
	}
	vm.Close()
	if err = os.Symlink(outside, filepath.Join(h.config.StateDir, "vms", "vm", "root")); err != nil {
		t.Fatal(err)
	}
	if err = clean(state{ID: "vm", Index: 3}); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(sentinel); err != nil {
		t.Fatal("clean followed symlink", err)
	}
}
func TestHelperRejectsUnsafeCgroups(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("cgroup authority checks require root")
	}
	h := helperFixture(t)
	for _, name := range []string{"../", "../cgroup", "a/../b", "/sys/fs/cgroup"} {
		if f, err := placementFD(name); err == nil {
			f.Close()
			t.Fatalf("accepted %q", name)
		}
	}
	// A symlink to a real cgroup would pass the filesystem-magic check if the
	// beneath/no-symlinks resolution policy were removed.
	fake := t.TempDir()
	if err := os.Symlink(h.config.CgroupRoot, filepath.Join(fake, "link")); err != nil {
		t.Fatal(err)
	}
	root, err := os.Open(fake)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	original := h.cgroup
	h.cgroup = root
	defer func() { h.cgroup = original }()
	if f, err := placementFD("link"); err == nil {
		f.Close()
		t.Fatal("accepted cgroup symlink")
	}
	if f, err := placementFD("."); err == nil {
		f.Close()
		t.Fatal("accepted ordinary filesystem as cgroup")
	}
}
func TestHelperDefaultCgroupPlacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "workload")
	uffdMust(t, os.Mkdir(path, 0755))
	root, err := os.Open(path)
	uffdMust(t, err)
	defer root.Close()
	h := authority{cgroup: root}
	control := filepath.Join(path, "cgroup.subtree_control")
	kind := filepath.Join(path, "cgroup.type")
	leaf := filepath.Join(path, defaultCgroupLeaf)
	owner := uint32(os.Geteuid())

	// Exercise the same pinned resolver on a regular filesystem without
	// requiring root or a writable cgroup2 mount.
	assertPlacement := func(name, want string) os.FileInfo {
		t.Helper()
		f, err := h.openPlacement(name, owner)
		uffdMust(t, err)
		defer f.Close()
		got, err := f.Stat()
		uffdMust(t, err)
		expected, err := os.Stat(want)
		uffdMust(t, err)
		if !os.SameFile(got, expected) {
			t.Fatalf("placement %q did not pin %s", name, want)
		}
		return got
	}
	assertRejected := func(owner uint32, reason string) {
		t.Helper()
		f, err := h.openPlacement(".", owner)
		if err == nil {
			f.Close()
			t.Fatalf("accepted unsafe default placement: %s", reason)
		}
		if reason != "" && !strings.Contains(err.Error(), reason) {
			t.Fatalf("rejected default placement for the wrong reason: %v", err)
		}
	}

	// The hierarchy root has no cgroup.type, but can host both processes
	// and delegated controllers without creating a shared leaf.
	uffdMust(t, os.WriteFile(control, []byte("cpu memory\n"), 0600))
	assertPlacement("", path)
	if _, err := os.Lstat(leaf); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("hierarchy root created a default leaf: %v", err)
	}

	uffdMust(t, os.WriteFile(kind, []byte("domain\n"), 0600))
	uffdMust(t, os.WriteFile(control, []byte("\n"), 0600))
	assertPlacement(".", path)
	uffdMust(t, os.WriteFile(control, []byte("cpu memory\n"), 0600))
	if f, err := h.placementFD(""); err == nil {
		f.Close()
		t.Fatal("default placement accepted a non-cgroup filesystem")
	}
	if _, err := os.Lstat(leaf); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("default leaf was created before checking the filesystem: %v", err)
	}

	// The original root FD remains authoritative if its path is replaced.
	oldPath := path
	path += "-pinned"
	uffdMust(t, os.Rename(oldPath, path))
	uffdMust(t, os.Mkdir(oldPath, 0755))
	leaf = filepath.Join(path, defaultCgroupLeaf)
	created := func() os.FileInfo {
		defer unix.Umask(unix.Umask(0077))
		return assertPlacement("", leaf)
	}()
	if mode := created.Mode().Perm(); mode != 0755 {
		t.Fatalf("default leaf mode under umask 0077 = %o, want 0755", mode)
	}
	kind = filepath.Join(leaf, "cgroup.type")
	control = filepath.Join(leaf, "cgroup.subtree_control")
	uffdMust(t, os.WriteFile(kind, []byte("domain\n"), 0600))
	uffdMust(t, os.WriteFile(control, []byte("\n"), 0600))
	if reused := assertPlacement(".", leaf); !os.SameFile(created, reused) {
		t.Fatal("default placement did not reuse the existing leaf")
	}
	assertRejected(owner+1, "must be owned by UID")
	uffdMust(t, os.Chmod(leaf, 0777))
	assertRejected(owner, "not writable by others")
	uffdMust(t, os.Chmod(leaf, 0755))
	uffdMust(t, os.WriteFile(kind, []byte("threaded\n"), 0600))
	assertRejected(owner, "must be a domain cgroup")
	uffdMust(t, os.WriteFile(kind, []byte("domain\n"), 0600))
	uffdMust(t, os.WriteFile(control, []byte("cpu\n"), 0600))
	assertRejected(owner, "must not delegate")
	uffdMust(t, os.RemoveAll(leaf))
	uffdMust(t, os.Symlink(oldPath, leaf))
	assertRejected(owner, "")
	for _, name := range []string{"runtime-run", "template-builder-example"} {
		child := filepath.Join(path, name)
		uffdMust(t, os.Mkdir(child, 0755))
		assertPlacement(name, child)
	}
}

func TestHelperAuthorityRejectsWritableAssets(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("authority ownership checks require root")
	}
	h := helperFixture(t)
	for _, path := range []string{h.config.Firecracker, h.config.Kernel} {
		if err := os.Chmod(path, 0666); err != nil {
			t.Fatal(err)
		}
		if other, err := openAuthority(); err == nil {
			other.close()
			t.Fatal("accepted writable asset")
		}
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("SUDO_UID", "1005")
	if other, err := openAuthority(); err == nil {
		other.close()
		t.Fatal("accepted foreign configured caller")
	}
	t.Setenv("SUDO_UID", "1004")
	if err := h.slots.Chmod(0755); err != nil {
		t.Fatal(err)
	}
	if other, err := openAuthority(); err == nil {
		other.close()
		t.Fatal("accepted listable slots directory")
	}
	if err := h.slots.Chmod(0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(h.config.StateDir, 0755); err != nil {
		t.Fatal(err)
	}
	if other, err := openAuthority(); err == nil {
		other.close()
		t.Fatal("accepted listable stateDir")
	}
}
func TestHelperRejectsLegacyPathFlags(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("CLI authority checks require root")
	}
	_ = helperFixture(t)
	previous := os.Args
	defer func() { os.Args = previous }()
	for _, flag := range []string{"dir", "disk", "binary", "kernel", "dest", "pid", "start", "cgroup", "cgroup-dev", "cgroup-ino", "index", "mem", "state", "spec"} {
		os.Args = []string{"vmm-helper", "spawn", "--id", "vm", "--slot", strconv.Itoa(3), "--" + flag, "/tmp/foreign"}
		if err := mainErr(); err == nil || !strings.Contains(err.Error(), "flag provided but not defined") {
			t.Fatalf("legacy --%s was not rejected by the CLI: %v", flag, err)
		}
	}
}
func TestHelperDescriptorLookupsRejectMagiclinks(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("descriptor checks require root")
	}
	h := helperFixture(t)
	p := nodeFile(t, h, "vms/vm/rootfs.ext4")
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	link := filepath.Join(h.config.Home, "magic")
	if err = os.Symlink("/proc/self/fd/"+strconv.Itoa(int(f.Fd())), link); err != nil {
		t.Fatal(err)
	}
	if opened, err := beneath(h.home, "magic", unix.O_RDONLY, 0); err == nil {
		opened.Close()
		t.Fatal("magiclink accepted")
	}
}

func TestHelperInternalRejectsPipe(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if err = json.NewEncoder(w).Encode(42); err != nil {
		t.Fatal(err)
	}
	var value int
	if err = readChildRequest(r, &value); err == nil {
		t.Fatal("pipe authorized internal child")
	}
}
func TestHelperInternalRequiresRootSocketpair(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("root peer fixture requires root")
	}
	parent, child, err := requestSocket()
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	defer child.Close()
	if err = json.NewEncoder(parent).Encode(42); err != nil {
		t.Fatal(err)
	}
	var value int
	if err = readChildRequest(child, &value); err != nil || value != 42 {
		t.Fatalf("root socketpair refused: %d %v", value, err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "named.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	f, err := conn.File()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = json.NewEncoder(peer).Encode(42); err != nil {
		t.Fatal(err)
	}
	if err = readChildRequest(f, &value); err == nil {
		t.Fatal("named root service authorized internal child")
	}
}

func TestHelperReservesOneSlotPerID(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("slot authority fixture requires root")
	}
	_ = helperFixture(t)
	if err := reserveSlot(state{ID: "vm", Index: 4}); err == nil {
		t.Fatal("duplicate id acquired another slot")
	}
	if err := reserveSlot(state{ID: "new", Index: 4}); err != nil {
		t.Fatal(err)
	}
	if err := reserveSlot(state{ID: "foreign", Index: 4}); err == nil {
		t.Fatal("existing slot was overwritten")
	}
}

func TestSlotIndexRecognizesOwnPublications(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	s := state{ID: "saved", Index: 1}
	check := func(id string, present bool, reloads uint64) {
		t.Helper()
		slot, found, err := h.lookupSlotByID(id)
		if err != nil || found != present || found && slot != s.Index {
			t.Fatalf("lookup %q: slot=%d found=%t err=%v", id, slot, found, err)
		}
		if h.idxReloads != reloads {
			t.Fatalf("lookup %q: %d disk reloads, want %d", id, h.idxReloads, reloads)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(h.reserveSlot(s))
	check(s.ID, true, 0)
	s.ExecutionStarted = true
	must(h.save(s))
	check(s.ID, true, 0)
	must(h.unlinkSlotState(s.Index))
	check(s.ID, false, 0)

	path := filepath.Join(h.slots.Name(), stateName(s.Index))
	record := func(id string) []byte {
		t.Helper()
		b, err := json.Marshal(state{ID: id, Index: s.Index})
		must(err)
		return b
	}
	must(os.WriteFile(path, record("first"), 0600))
	check("first", true, 1)
	must(os.WriteFile(path, record("other"), 0600))
	check("first", false, 2)
	check("other", true, 2)
	atomicWriteFile(t, path, record("third"))
	check("other", false, 3)
	check("third", true, 3)
	must(os.Remove(path))
	check("third", false, 4)

	// A second MOVED_TO can coalesce with our own. The inode check must
	// still reject the saved stamp. Mixed move/write masks must reload too.
	must(h.save(s))
	atomicWriteFile(t, path, record("moved"))
	check(s.ID, false, 5)
	check("moved", true, 5)
	must(h.save(s))
	must(os.WriteFile(path, record("mixed"), 0600))
	check(s.ID, false, 6)
	check("mixed", true, 6)
}

func TestReserveSlotDuplicateCleansTemporaryFile(t *testing.T) {
	h, network := slotNetworkFixture(t)
	other, err := network.open(h.slots.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer other.close()
	// Separate authorities contend on ids.lock, with disjoint slot locks.
	start := make(chan struct{})
	results := make(chan error, 2)
	for i, a := range []*authority{h, other} {
		go func() {
			<-start
			unlock, err := a.lockSlot(i + 1)
			if err == nil {
				err = a.reserveSlot(state{ID: "one-owner", Index: i + 1})
				unlock()
			}
			results <- err
		}()
	}
	close(start)
	successes := 0
	for range 2 {
		if err := <-results; err == nil {
			successes++
		} else if !strings.Contains(err.Error(), "id already owns a slot") {
			t.Errorf("unexpected reservation error: %v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("duplicate ID acquired %d slots", successes)
	}
	for _, n := range []int{1, 2} {
		if _, err := os.Lstat(filepath.Join(h.slots.Name(), stateName(n)+".tmp")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("slot %d temporary file after reservation: %v", n, err)
		}
	}
}

func TestStateMountRequiresNosuidNoexec(t *testing.T) {
	for _, flags := range []int64{0, unix.ST_NOSUID, unix.ST_NOEXEC} {
		if err := validateStateMount(flags); err == nil {
			t.Fatalf("unsafe mount flags %x accepted", flags)
		}
	}
	if err := validateStateMount(unix.ST_NOSUID | unix.ST_NOEXEC | unix.ST_RDONLY); err != nil {
		t.Fatal(err)
	}
}

func TestProtectedHardlinksPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "protected_hardlinks")
	previous := protectedHardlinksPath
	protectedHardlinksPath = path
	t.Cleanup(func() { protectedHardlinksPath = previous })
	for _, value := range []string{"0\n", "2\n", "", "garbage\n"} {
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		if err := requireProtectedHardlinks(); err == nil {
			t.Fatalf("accepted fs.protected_hardlinks=%q", value)
		}
	}
	if err := os.WriteFile(path, []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := requireProtectedHardlinks(); err != nil {
		t.Fatal(err)
	}
}

func TestHelperRejectsUnsafeStateMount(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("state mount fixtures require root")
	}
	for _, tc := range []struct {
		name  string
		flags uintptr
	}{{"suid-exec", 0}, {"nosuid-exec", unix.MS_NOSUID}, {"suid-noexec", unix.MS_NOEXEC}} {
		t.Run(tc.name, func(t *testing.T) {
			h := helperFixture(t)
			c := h.config
			c.StateDir = t.TempDir()
			if err := os.Chmod(c.StateDir, 0711); err != nil {
				t.Fatal(err)
			}
			mountStateFixture(t, c.StateDir, tc.flags)
			b, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(jailConfigPath, b, 0644); err != nil {
				t.Fatal(err)
			}
			other, err := openAuthority()
			if other != nil {
				other.close()
			}
			if err == nil || !strings.Contains(err.Error(), "nosuid,noexec") {
				t.Fatalf("unsafe state mount accepted or wrong refusal: %v", err)
			}
		})
	}
}

func TestHelperRejectsDisabledProtectedHardlinks(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("helper authority fixture requires root")
	}
	_ = helperFixture(t)
	path := filepath.Join(t.TempDir(), "protected_hardlinks")
	if err := os.WriteFile(path, []byte("0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := protectedHardlinksPath
	protectedHardlinksPath = path
	t.Cleanup(func() { protectedHardlinksPath = previous })
	other, err := openAuthority()
	if other != nil {
		other.close()
	}
	if err == nil || !strings.Contains(err.Error(), "fs.protected_hardlinks must equal 1") {
		t.Fatalf("disabled hardlink protection accepted or wrong refusal: %v", err)
	}
}
