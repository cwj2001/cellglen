package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/qos"
	"golang.org/x/sys/unix"
)

func testDriver(t *testing.T) Driver {
	t.Helper()
	dir := t.TempDir()
	for name, script := range map[string]string{
		"sudo":   "#!/bin/sh\n[ \"$1\" = -n ] || exit 1\nshift\nexec \"$@\"\n",
		"helper": "#!/bin/sh\ncase $1 in\nstatus) printf '%s' \"$TEST_STATUS\";;\nlist) printf '%s' \"$TEST_LIST\";;\nkill|clean) [ \"$2\" = --id ] && [ \"$3\" = one ] || exit 1;;\n*) exit 1;;\nesac\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("TEST_STATUS", `{"run":{},"alive":false,"slot":0}`)
	t.Setenv("TEST_LIST", `[]`)
	return Driver{Root: t.TempDir(), Helper: filepath.Join(dir, "helper")}
}

func TestIsProcStatGone(t *testing.T) {
	for _, err := range []error{os.ErrNotExist, unix.ESRCH} {
		if !isProcStatGone(&os.PathError{Op: "read", Path: "/proc/123/stat", Err: err}) {
			t.Errorf("proc stat error %v did not identify an exited process", err)
		}
	}
	if isProcStatGone(unix.EACCES) {
		t.Fatal("unreadable proc stat treated as an exited process")
	}
}

func TestIdentityAndHelperStatus(t *testing.T) {
	r, alive, err := ProcessIdentity(os.Getpid())
	if err != nil || !alive || r.StartTicks == 0 {
		t.Fatalf("identity: %+v %v %v", r, alive, err)
	}
	d := testDriver(t)
	b, _ := json.Marshal(Status{Run: r, Alive: true, Slot: 3})
	t.Setenv("TEST_STATUS", string(b))
	actual, alive, err := d.Alive("one")
	if err != nil || !alive || actual != r {
		t.Fatalf("status: %+v %v %v", actual, alive, err)
	}
	entries, _ := json.Marshal([]ListEntry{{ID: "one", Slot: 3, Run: r, Alive: true}, {ID: "dead", Slot: 4, Alive: false}})
	t.Setenv("TEST_LIST", string(entries))
	ids, err := d.List()
	if err != nil || len(ids) != 1 || ids[0] != "one" {
		t.Fatalf("list: %v %v", ids, err)
	}
	if err = d.Kill(context.Background(), "one"); err != nil {
		t.Fatal(err)
	}
}

func TestStatusSlotRequiresExactSlot(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	sock, calls := startMockHelperDaemon(t, func(req HelperRPCRequest, _ []byte) mockRPCResult {
		if req.Verb != "status" || !reflect.DeepEqual(req.Args, []string{"--id", "one", "--slot", "7"}) {
			t.Errorf("not an exact-slot status request: %+v", req)
		}
		return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: []byte(`{"slot":8}`)}
	})
	t.Setenv(HelperDaemonSocketEnv, sock)
	d := Driver{Root: t.TempDir(), Helper: "/test/helper"}
	for _, slot := range []int{-1, 0, 32768} {
		if _, err := d.StatusSlot(t.Context(), "one", slot); err == nil || calls.Load() != 0 {
			t.Fatalf("invalid slot %d reached the helper: %v", slot, err)
		}
	}
	if _, err := d.StatusSlot(t.Context(), "one", 7); err == nil || calls.Load() != 1 {
		t.Fatalf("conflicting slot accepted: calls=%d err=%v", calls.Load(), err)
	}
}

func TestAliveContextInterruptsBlockedStatus(t *testing.T) {
	d := testDriver(t)
	if err := os.WriteFile(d.Helper, []byte("#!/bin/sh\nexec sleep 5\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := d.AliveContext(ctx, "one")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("blocked status returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("status helper outlived the proof deadline")
	}
}

func TestDriverRejectsUnsafeIDs(t *testing.T) {
	d := Driver{Root: t.TempDir()}
	for _, id := range []string{"", "../foreign", "a/b", "a b"} {
		if _, _, err := d.Alive(id); err == nil {
			t.Fatalf("accepted %q", id)
		}
		if err := d.Kill(context.Background(), id); err == nil {
			t.Fatalf("kill accepted %q", id)
		}
	}
}
func TestMissingRunIsNotAlive(t *testing.T) {
	d := testDriver(t)
	_, alive, err := d.Alive("missing")
	if err != nil || alive {
		t.Fatalf("missing: %v %v", alive, err)
	}
	ids, err := d.List()
	if err != nil || len(ids) != 0 {
		t.Fatalf("list %v %v", ids, err)
	}
}

func TestDriverCreateSnapshot(t *testing.T) {
	d := testDriver(t)
	t.Setenv(HelperDaemonSocketEnv, "off")
	if err := os.WriteFile(d.Helper, []byte(`#!/bin/sh
[ -f "$TEST_SNAPSHOT_CREATED" ] || { echo 'snapshot API not completed' >&2; exit 1; }
printf '%s\n' "$@" >> "$TEST_ADOPT_LOG"
`), 0700); err != nil {
		t.Fatal(err)
	}

	const id, snapshot = "vm-one", "capture"
	dest := filepath.Join(d.Root, "snapshots", snapshot)
	if err := os.MkdirAll(dest, 0700); err != nil {
		t.Fatal(err)
	}
	// Force the on-disk socket path past sun_path even with a short TMPDIR.
	stateDir := filepath.Join(t.TempDir(), strings.Repeat("s", 108))
	runDir := filepath.Join(stateDir, "vms", id, "root", "run")
	if err := os.MkdirAll(runDir, 0700); err != nil {
		t.Fatal(err)
	}
	run, err := os.Open(runDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = run.Close() })
	socket := fmt.Sprintf("/proc/self/fd/%d/api.sock", run.Fd())

	config, err := json.Marshal(JailConfig{
		UIDBase:          100000,
		Slots:            1,
		NodeUID:          1,
		Home:             d.Root,
		Firecracker:      filepath.Join(d.Root, "firecracker"),
		Kernel:           filepath.Join(d.Root, "kernel"),
		CgroupRoot:       filepath.Join(d.Root, "cgroup"),
		StateDir:         stateDir,
		MaxCaptureMiB:    1,
		ControlAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
	})
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(d.Root, "jail.json")
	if err := os.WriteFile(configPath, config, 0600); err != nil {
		t.Fatal(err)
	}
	originalConfigPath := JailConfigPath
	JailConfigPath = configPath
	t.Cleanup(func() { JailConfigPath = originalConfigPath })
	d.loadAPIJailConfig = func(path string) (JailConfig, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return JailConfig{}, err
		}
		return DecodeJailConfig(data)
	}

	for _, tc := range []struct {
		snapshotType string
		syncFiles    bool
		ephemeral    bool
		create       func(*Driver, context.Context, string, string) error
	}{
		{"Full", true, false, (*Driver).CreateSnapshot},
		{"Diff", false, false, (*Driver).CreateDiffSnapshot},
		{"Full", true, true, (*Driver).CreateEphemeralSnapshot},
		{"Diff", false, true, (*Driver).CreateEphemeralDiffSnapshot},
	} {
		t.Run(fmt.Sprintf("%s/ephemeral=%t", tc.snapshotType, tc.ephemeral), func(t *testing.T) {
			dir := t.TempDir()
			created := filepath.Join(dir, "snapshot-created")
			adoptLog := filepath.Join(dir, "adopt.log")
			t.Setenv("TEST_SNAPSHOT_CREATED", created)
			t.Setenv("TEST_ADOPT_LOG", adoptLog)
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPut || r.RequestURI != "/snapshot/create" {
					http.Error(w, fmt.Sprintf("unexpected request %s %s", r.Method, r.RequestURI), http.StatusBadRequest)
					return
				}
				want := map[string]any{
					"snapshot_type":       tc.snapshotType,
					"snapshot_path":       "/out/snapshot.state",
					"mem_file_path":       "/out/snapshot.mem",
					"sync_snapshot_files": tc.syncFiles,
				}
				var got map[string]any
				if err := json.NewDecoder(r.Body).Decode(&got); err != nil || !reflect.DeepEqual(got, want) {
					http.Error(w, fmt.Sprintf("request body = %v (%v), want %v", got, err, want), http.StatusBadRequest)
					return
				}
				if err := os.WriteFile(created, nil, 0600); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			})}
			served := make(chan error, 1)
			go func() { served <- server.Serve(listener) }()
			t.Cleanup(func() {
				_ = server.Close()
				if err := <-served; !errors.Is(err, http.ErrServerClosed) {
					t.Errorf("serve snapshot API: %v", err)
				}
			})

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := tc.create(&d, ctx, id, dest); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(adoptLog)
			if err != nil {
				t.Fatal(err)
			}
			want := "adopt\n--id\n" + id + "\n--snapshot\n" + snapshot + "\n"
			if tc.ephemeral {
				want += "--ephemeral\n"
			}
			if string(got) != want {
				t.Fatalf("helper args = %q, want %q", got, want)
			}
		})
	}
}

func TestDriverSnapshotIdentifiers(t *testing.T) {
	d := Driver{Root: t.TempDir()}
	dir := filepath.Join(d.Root, "snapshots", "capture")
	if id, err := d.snapshotID(Snapshot{Mem: filepath.Join(dir, "snapshot.mem"), State: filepath.Join(dir, "snapshot.state")}); err != nil || id != "capture" {
		t.Fatalf("snapshot: %q %v", id, err)
	}
	for _, s := range []Snapshot{{Mem: "/etc/shadow", State: "/etc/passwd"}, {Mem: filepath.Join(dir, "snapshot.mem"), State: filepath.Join(dir, "other.state")}} {
		if _, err := d.snapshotID(s); err == nil {
			t.Fatal("accepted non-identifier snapshot layout")
		}
	}
}

func TestDriverCanonicalTemplateSnapshotIdentifier(t *testing.T) {
	d := Driver{Root: t.TempDir()}
	id := "template-" + strings.Repeat("a", 64)
	dir := filepath.Join(d.Root, "snapshots", id)
	if got, err := d.snapshotID(Snapshot{Mem: filepath.Join(dir, "snapshot.mem"), State: filepath.Join(dir, "snapshot.state")}); err != nil || got != id {
		t.Fatalf("full canonical template identity rejected: id=%q err=%v", got, err)
	}
	if _, err := d.vm(id); err == nil {
		t.Fatal("snapshot exception broadened native VM identifiers")
	}
	for _, invalid := range []string{
		strings.Repeat("a", 65), "template-" + strings.Repeat("a", 63),
		"template-" + strings.Repeat("a", 65), "template-" + strings.Repeat("A", 64),
		"template-" + strings.Repeat("g", 64), "../" + id, id + "/foreign",
	} {
		if _, err := d.snapshotDirID(filepath.Join(d.Root, "snapshots", invalid)); err == nil {
			t.Fatalf("accepted unsupported snapshot identifier %q", invalid)
		}
	}
}
func TestKillIdentityRejectsRecycledIdentity(t *testing.T) {
	r, _, err := ProcessIdentity(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	r.StartTicks++
	if err = KillIdentity(r); err != nil {
		t.Fatal(err)
	}
}

// A signal delivered to the polling thread makes poll(2) fail with EINTR
// even with a zero timeout. Liveness must not turn that into an error: the
// helper treated it as "VMM exited" and failed healthy starts under load.
func TestIdentityLivenessSurvivesSignalInterruption(t *testing.T) {
	cmd := exec.Command("sleep", "600")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tid := unix.Gettid()
	pid := os.Getpid()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				// SIGURG is the Go runtime's own preemption signal: handled,
				// harmless, and enough to interrupt a blocking syscall.
				_ = unix.Tgkill(pid, tid, unix.SIGURG)
			}
		}
	}()
	defer func() { close(stop); <-done }()
	for i, deadline := 0, time.Now().Add(2*time.Second); time.Now().Before(deadline); i++ {
		if _, alive, err := ProcessIdentity(cmd.Process.Pid); err != nil || !alive {
			t.Fatalf("live process misreported after %d checks: alive=%v err=%v", i, alive, err)
		}
	}
}

func TestPollGroupExitBoundsSustainedInterruption(t *testing.T) {
	for _, timeout := range []time.Duration{0, time.Millisecond} {
		t.Run(timeout.String(), func(t *testing.T) {
			calls, late := 0, 0
			exited, err := pollGroupExitWith(-1, timeout, func(_ []unix.PollFd, milliseconds int) (int, error) {
				calls++
				if calls > 1001 {
					return 0, errors.New("poll exceeded interruption bound")
				}
				if milliseconds == 0 {
					late++
				}
				if calls == 1 && timeout > 0 {
					time.Sleep(2 * timeout)
				}
				return 0, unix.EINTR
			})
			if exited || !errors.Is(err, unix.EINTR) || late > 1001 || calls < 1000 || calls > 1001 {
				t.Fatalf("sustained interruption: exited=%v err=%v calls=%d zero-timeout=%d", exited, err, calls, late)
			}
		})
	}
}

func TestPollGroupExitRetriesTransientInterruption(t *testing.T) {
	calls := 0
	exited, err := pollGroupExitWith(-1, 0, func(p []unix.PollFd, _ int) (int, error) {
		calls++
		if calls < 4 {
			return 0, unix.EINTR
		}
		p[0].Revents = unix.POLLIN
		return 1, nil
	})
	if err != nil || !exited || calls != 4 {
		t.Fatalf("transient interruption: exited=%v err=%v calls=%d", exited, err, calls)
	}
}

// init runs on the initial thread, unlike tests dispatched by testing's runner.
func init() {
	if os.Getenv("FC_TEST_EXIT_LEADER") != "1" {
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

func TestIdentityAndKillWithExitedLeader(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "FC_TEST_EXIT_LEADER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	deadline := time.Now().Add(5 * time.Second)
	for {
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", cmd.Process.Pid))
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
	r, alive, err := ProcessIdentity(cmd.Process.Pid)
	if err != nil || !alive {
		t.Fatalf("live thread group with zombie leader: %+v alive=%v err=%v", r, alive, err)
	}
	fd, err := unix.PidfdOpen(r.PID, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	if n, err := unix.Poll(poll, 0); err != nil || n != 0 {
		t.Fatalf("worker exited before kill: n=%d err=%v", n, err)
	}
	if err = KillIdentity(r); err != nil {
		t.Fatal(err)
	}
	if _, err = unix.Poll(poll, 0); err != nil || poll[0].Revents&unix.POLLIN == 0 {
		t.Fatalf("kill returned before whole group exited: events=%x err=%v", poll[0].Revents, err)
	}
	if actual, alive, err := ProcessIdentity(r.PID); err != nil || alive || actual != r {
		t.Fatalf("unreaped exited group: %+v alive=%v err=%v", actual, alive, err)
	}
}

func TestResumeUsesHelperCustody(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	for _, allowed := range []bool{false, true} {
		daemon, calls := startMockHelperDaemon(t, func(req HelperRPCRequest, _ []byte) mockRPCResult {
			if req.Verb != "resume" || !reflect.DeepEqual(req.Args, []string{"--id", "one"}) {
				t.Errorf("unexpected resume authorization: %+v", req)
			}
			if !allowed {
				return mockRPCResult{resp: HelperRPCResponse{Error: "installed network receipt mismatch"}}
			}
			return mockRPCResult{resp: HelperRPCResponse{OK: true}}
		})
		t.Setenv(HelperDaemonSocketEnv, daemon)
		d := Driver{Root: t.TempDir(), Helper: "/test/helper"}
		err := d.Resume(t.Context(), "one")
		if (allowed && err != nil) || (!allowed && (err == nil || !strings.Contains(err.Error(), "installed network receipt mismatch"))) || calls.Load() != 1 {
			t.Fatalf("resume allowed=%t calls=%d: %v", allowed, calls.Load(), err)
		}
	}
}

func TestBootDistinguishesSpawnACKLossFromRejection(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	for _, tc := range []struct {
		name   string
		result mockRPCResult
		lost   bool
	}{
		{"disconnected", mockRPCResult{drop: true}, true},
		{"legacy-error", mockRPCResult{resp: HelperRPCResponse{Error: SpawnRejectionProof}}, true},
		{"proven-rejection", mockRPCResult{resp: HelperRPCResponse{Error: "spawn refused"}, output: []byte(SpawnRejectionProof)}, false},
		{"incomplete", mockRPCResult{resp: HelperRPCResponse{OK: true}, output: []byte(`{"PID":123}`)}, true},
		{"partial-json", mockRPCResult{resp: HelperRPCResponse{OK: true}, output: []byte(`{"PID":123,"StartTicks":456`)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, _, disk, _ := uffdRestoreFixture(t)
			daemon, calls := startMockHelperDaemon(t, func(req HelperRPCRequest, _ []byte) mockRPCResult {
				if req.Verb != "spawn" {
					t.Errorf("spawn failure reached %s", req.Verb)
				}
				return tc.result
			})
			t.Setenv(HelperDaemonSocketEnv, daemon)
			run, err := d.Boot(t.Context(), "vm", Machine{VCPUs: 1, MemoryMiB: 64}, disk, Network{Namespace: "cgvm-7"}, Placement{}, "")
			if err == nil || SpawnACKLost(err) != tc.lost || run != (RunIdentity{}) || calls.Load() != 1 {
				t.Fatalf("spawn failure: identity=%+v calls=%d lost=%t error=%v", run, calls.Load(), SpawnACKLost(err), err)
			}
		})
	}
	t.Run("daemon-unreachable", func(t *testing.T) {
		d, _, disk, _ := uffdRestoreFixture(t)
		t.Setenv(HelperDaemonSocketEnv, filepath.Join(t.TempDir(), "absent.sock"))
		if run, err := d.Boot(t.Context(), "vm", Machine{VCPUs: 1, MemoryMiB: 64}, disk, Network{Namespace: "cgvm-7"}, Placement{}, ""); err == nil || SpawnACKLost(err) || run != (RunIdentity{}) {
			t.Fatalf("undispatched daemon call: run=%+v error=%v", run, err)
		}
	})
	t.Run("sudo-not-started", func(t *testing.T) {
		d, _, disk, _ := uffdRestoreFixture(t)
		t.Setenv(HelperDaemonSocketEnv, "off")
		t.Setenv("PATH", t.TempDir())
		if run, err := d.Boot(t.Context(), "vm", Machine{VCPUs: 1, MemoryMiB: 64}, disk, Network{Namespace: "cgvm-7"}, Placement{}, ""); err == nil || SpawnACKLost(err) || run != (RunIdentity{}) {
			t.Fatalf("undispatched sudo call: run=%+v error=%v", run, err)
		}
	})
}

func TestSharedFSBootUsesSlotVsockInBothNetworkModes(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	for _, airGapped := range []bool{false, true} {
		t.Run(fmt.Sprintf("air-gapped=%t", airGapped), func(t *testing.T) {
			d, _, disk, _ := uffdRestoreFixture(t)
			path := filepath.Join(d.Root, "vms/vm/sharedfs.sock")
			listener, err := net.Listen("unix", path)
			uffdMust(t, err)
			defer listener.Close()
			wantSpawn := []string{"--id", "vm", "--slot", "7"}
			network := Network{Namespace: "cgvm-7"}
			if airGapped {
				network = Network{Slot: 7}
				wantSpawn = append(wantSpawn, "--no-nic")
			}
			daemon, calls := startMockHelperDaemon(t, func(req HelperRPCRequest, input []byte) mockRPCResult {
				switch req.Verb {
				case "spawn":
					want := fmt.Sprintf(`{"vcpus":1,"memoryMiB":64,"vsock":{"guest_cid":3,"uds_path":"/vsock/vsock.sock"},"sharedFSSock":%q}`, path)
					if !reflect.DeepEqual(req.Args, wantSpawn) || string(input) != want {
						t.Errorf("spawn args %v payload %s, want %v %s", req.Args, input, wantSpawn, want)
					}
					return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: []byte(`{"PID":123,"StartTicks":456}`)}
				case "boot":
					if want := []string{"--id", "vm", "--slot", "7", "--mode", "cold"}; !reflect.DeepEqual(req.Args, want) {
						t.Errorf("boot args %v, want %v", req.Args, want)
					}
				default:
					t.Errorf("unexpected helper verb %q", req.Verb)
				}
				return mockRPCResult{resp: HelperRPCResponse{OK: true}}
			})
			t.Setenv(HelperDaemonSocketEnv, daemon)
			m := Machine{VCPUs: 1, MemoryMiB: 64, SharedFSSock: path, Vsock: &VsockConfig{GuestCID: VsockMinGuestCID, UDSPath: "/vsock/vsock.sock"}}
			run, err := d.Boot(t.Context(), "vm", m, disk, network, Placement{}, "")
			if err != nil || run.PID != 123 || calls.Load() != 2 {
				t.Fatalf("boot run=%+v calls=%d err=%v", run, calls.Load(), err)
			}
			m.Vsock.GuestCID = 9
			if _, err := d.Boot(t.Context(), "vm", m, disk, network, Placement{}, ""); err == nil || calls.Load() != 2 {
				t.Fatalf("boot with wrong CID reached helper: calls=%d err=%v", calls.Load(), err)
			}
			m.Vsock.GuestCID = VsockMinGuestCID
			m.SharedFSSock = filepath.Join(d.Root, "vms/other/sharedfs.sock")
			if _, err := d.Boot(t.Context(), "vm", m, disk, network, Placement{}, ""); err == nil || calls.Load() != 2 {
				t.Fatalf("boot with another VM socket reached helper: calls=%d err=%v", calls.Load(), err)
			}
		})
	}
}

func TestRewindKeepsExactHelperSlotUntilReplacement(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	for _, mode := range []string{"network", "vsock-uffd", "sharedfs-uffd"} {
		t.Run(mode, func(t *testing.T) {
			d, snap, disk, socket := uffdRestoreFixture(t)
			snap.Rewind = true
			limit := &egress.ConnLimit{MaxConcurrentConns: 32, NewConnsPerSecond: 7, NewConnsBurst: 4}
			ctx := WithEffectiveQoS(t.Context(), qos.WorkloadQoS{NetworkConnLimit: limit})
			network := Network{Namespace: "cgvm-7"}
			if mode != "network" {
				uffdListener(t, socket)
				network = Network{Slot: 7}
				snap.Vsock = &VsockConfig{GuestCID: VsockMinGuestCID, UDSPath: JailVsockSock}
				if mode == "sharedfs-uffd" {
					snap.Vsock.GuestCID = VsockMinGuestCID
					snap.SharedFSSock = filepath.Join(d.Root, "vms/vm/sharedfs.sock")
					uffdListener(t, snap.SharedFSSock)
				}
			} else {
				snap.Mem = filepath.Join(filepath.Dir(snap.State), "snapshot.mem")
			}
			daemon, calls := startMockHelperDaemon(t, func(req HelperRPCRequest, input []byte) mockRPCResult {
				want := []string{"--id", "vm", "--slot", "7"}
				var out []byte
				switch req.Verb {
				case "kill":
				case "spawn":
					var wantLimit *egress.ConnLimit
					if mode != "network" {
						want = append(want, "--no-nic")
					} else {
						wantLimit = limit
					}
					want = append(want, "--snapshot", "snap", "--rewind")
					if mode != "network" {
						want = append(want, "--uffd")
					}
					config, err := DecodeSpawnConfiguration(input)
					if err != nil || !reflect.DeepEqual(config.RequestedConnLimit, wantLimit) {
						t.Errorf("rewind did not carry the scoped connection request: %s (%v)", input, err)
					}
					if mode == "sharedfs-uffd" && (config.SharedFSSock != snap.SharedFSSock || config.Vsock == nil ||
						config.Vsock.GuestCID != VsockMinGuestCID || config.Vsock.UDSPath != "/vsock/vsock.sock") {
						t.Errorf("rewind lost the sharedfs socket or captured vsock placement: %s", input)
					}
					want = append(want, "--group", "placement")
					out = []byte(`{"PID":123,"StartTicks":456}`)
				case "boot":
					want = append(want, "--mode", "load")
				default:
					t.Errorf("unexpected operation during replacement: %s", req.Verb)
				}
				if !reflect.DeepEqual(req.Args, want) {
					t.Errorf("%s: got %v, want %v", req.Verb, req.Args, want)
				}
				return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: out}
			})
			t.Setenv(HelperDaemonSocketEnv, daemon)
			if mode == "network" {
				bad := WithEffectiveQoS(t.Context(), qos.WorkloadQoS{NetworkConnLimit: &egress.ConnLimit{NewConnsBurst: 7}})
				if _, err := d.Restore(bad, "vm", snap, disk, network, Placement{}); err == nil || calls.Load() != 0 {
					t.Fatalf("malformed connection budget reached spawn: calls=%d err=%v", calls.Load(), err)
				}
			}
			uffdMust(t, d.StopForRewind(ctx, "vm", 7))
			if calls.Load() != 1 {
				t.Fatal("stop released helper custody before replacement")
			}
			var run RunIdentity
			var err error
			p := Placement{Name: "placement"}
			if mode != "network" {
				run, err = d.RestoreWithUFFD(ctx, "vm", snap, disk, network, p, socket)
			} else {
				run, err = d.Restore(ctx, "vm", snap, disk, network, p)
			}
			if err != nil || run != (RunIdentity{PID: 123, StartTicks: 456}) || calls.Load() != 3 {
				t.Fatalf("replacement run=%+v calls=%d err=%v", run, calls.Load(), err)
			}
		})
	}
}

func TestKillAndKillSlotPassExactSlotToHelper(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "helper.log")
	for name, script := range map[string]string{
		"sudo": "#!/bin/sh\n[ \"$1\" = -n ] || exit 1\nshift\nexec \"$@\"\n",
		"helper": fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
case $1 in
status) printf '%%s' "$TEST_STATUS";;
kill|clean) exit 0;;
*) exit 1;;
esac
`, logPath),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	d := Driver{Root: t.TempDir(), Helper: filepath.Join(dir, "helper")}

	// Kill(id) must pass --slot discovered from status to both kill and clean.
	t.Setenv("TEST_STATUS", `{"run":{"pid":10,"startTicks":20},"alive":true,"slot":7}`)
	if err := d.Kill(context.Background(), "one"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	wantKill := "status --id one\nkill --id one --slot 7\nclean --id one --slot 7\n"
	if string(got) != wantKill {
		t.Fatalf("Kill helper args:\ngot:\n%s\nwant:\n%s", got, wantKill)
	}

	// KillSlot(id, slot) must pass --slot to status, kill, and clean (zero O(N) scans).
	if err := os.WriteFile(logPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.KillSlot(context.Background(), "one", 7); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	wantKillSlot := "status --id one --slot 7\nkill --id one --slot 7\nclean --id one --slot 7\n"
	if string(got) != wantKillSlot {
		t.Fatalf("KillSlot helper args:\ngot:\n%s\nwant:\n%s", got, wantKillSlot)
	}

	// KillSlot must fail closed if status reports a conflicting slot.
	t.Setenv("TEST_STATUS", `{"run":{},"alive":false,"slot":9}`)
	if err := d.KillSlot(context.Background(), "one", 7); err == nil || !strings.Contains(err.Error(), "invalid helper slot status") {
		t.Fatalf("KillSlot accepted conflicting slot: %v", err)
	}

	// KillSlot must skip kill/clean cleanly when the slot has no root custody.
	if err := os.WriteFile(logPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_STATUS", `{"run":{},"alive":false,"slot":0}`)
	if err := d.KillSlot(context.Background(), "one", 7); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "status --id one --slot 7\n" {
		t.Fatalf("KillSlot invoked kill/clean on absent slot:\n%s", got)
	}
}
