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
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func recordTestSpawn(t *testing.T, s *state, spec spawnSpec, run firecracker.RunIdentity) {
	t.Helper()
	binary, err := os.Open(os.Args[0])
	uffdMust(t, err)
	defer binary.Close()
	h := authority{binary: binary}
	uffdMust(t, h.recordSpawn(s, spec, run))
}

const standbyClaimInput = `{"driveRateLimit":{"bytesPerSec":5242880,"opsPerSec":50}}`

func standbyBootArgs(run firecracker.RunIdentity) []string {
	return append(standbyClaimArgs(run), "--mode", "standby")
}

func standbyClaimArgs(run firecracker.RunIdentity) []string {
	return []string{"--id", "vm", "--slot", "2", "--pid", strconv.Itoa(run.PID), "--start-ticks", strconv.FormatUint(run.StartTicks, 10)}
}

// A real slot, pidfd-observable child and Unix monitor. Even without root,
// exercise the mode and owner checks, descriptor pinning, and actual handoff.
type standbyFixture struct {
	h        *authority
	s        state
	api      string
	vsock    string
	vmConfig string
	mu       sync.Mutex
	calls    []standbyCall
}

type standbyCall struct {
	request string
	body    json.RawMessage
	before  state // durable disposition at the instant the monitor receives the request
}

func standbyAuthority(slots, vms, binary *os.File) *authority {
	c := testDaemonConfig(testDaemonNodeUID())
	c.Firecracker = binary.Name()
	c.DriveRateLimit = &firecracker.TokenBucketLimit{BytesPerSec: 10 << 20, OpsPerSec: 120}
	return &authority{config: c, policyHeld: true, slots: slots, vms: vms, binary: binary,
		slotFileCheck: allowSlotFile, gid: nonRootTestDaemonID(os.Getegid()),
		bootOwner: bootSocketOwner{os.Geteuid(), os.Getegid()}}
}

func (f *standbyFixture) daemon(t *testing.T) string {
	t.Helper()
	policy := filepath.Join(t.TempDir(), "policy.json")
	atomicWriteFile(t, policy, []byte(`{}`))
	srv := newDaemonServer(filepath.Join(shortSocketDir(t), "standby.sock"), policy, nil)
	srv.lockPolicy = func(path string) (io.Closer, error) { return unprivLockPolicy(path, false) }
	// Concurrent cold opens and artifact reloads must each own their FDs:
	// the daemon closes the losing generation even while the winner is live.
	srv.openAuth = func(*pidfdReaper) (*authority, error) {
		slots, err := os.Open(f.h.slots.Name())
		if err != nil {
			return nil, err
		}
		vms, err := os.Open(f.h.vms.Name())
		if err != nil {
			slots.Close()
			return nil, err
		}
		binary, err := os.Open(f.h.config.Firecracker)
		if err != nil {
			slots.Close()
			vms.Close()
			return nil, err
		}
		h := standbyAuthority(slots, vms, binary)
		h.config, h.netOps, h.bootID = f.h.config, f.h.netOps, f.h.bootID
		h.handoffAPI = f.h.handoffAPI
		return h, nil
	}
	return startTestDaemonServer(t, srv)
}

func newStandbyFixture(t *testing.T) *standbyFixture {
	t.Helper()
	dir := shortSocketDir(t)
	root := filepath.Join(dir, "vm/root")
	uffdMust(t, os.MkdirAll(filepath.Join(root, "run"), 0700))
	uffdMust(t, os.Mkdir(filepath.Join(root, "vsock"), 0700))
	vsock := filepath.Join(root, "vsock/vsock.sock")
	listener, err := net.Listen("unix", vsock)
	uffdMust(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	uffdMust(t, os.Chmod(vsock, 0660))
	slots, err := os.Open(t.TempDir())
	uffdMust(t, err)
	vms, err := os.Open(dir)
	uffdMust(t, err)
	binary, err := os.CreateTemp(dir, "firecracker-")
	uffdMust(t, err)
	_, err = binary.WriteString("original executable")
	uffdMust(t, err)
	h := standbyAuthority(slots, vms, binary)
	t.Cleanup(h.close)

	child := exec.Command("sleep", "60")
	uffdMust(t, child.Start())
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	run, alive, err := firecracker.ProcessIdentity(child.Process.Pid)
	if err != nil || !alive {
		t.Fatalf("standby child unavailable: %v", err)
	}
	s := state{ID: "vm", Index: 2, AirGapped: true, ExecutionStarted: true, StandbyState: firecracker.StandbyClaiming,
		ClaimAttempted: true, NetworkClaiming: true, NetworkClaimed: true}
	spec := spawnSpec{ID: s.ID, Index: s.Index, AirGapped: true, Snapshot: "template-" + strings.Repeat("a", 64),
		Configuration: firecracker.SpawnConfiguration{VolumeSlots: 2, ReadOnlyDrives: []string{"/images/tools"},
			Vsock: &firecracker.VsockConfig{GuestCID: 3, UDSPath: firecracker.JailVsockSock}}}
	uffdMust(t, h.recordSpawn(&s, spec, run))
	uffdMust(t, h.save(s))
	s, err = h.loadSlot(s.Index, nil)
	uffdMust(t, err)
	st, err := statFile(binary)
	uffdMust(t, err)
	want := binaryIdentity{st.Dev, st.Ino, st.Size, st.Mtim.Sec, st.Mtim.Nsec, st.Ctim.Sec, st.Ctim.Nsec}
	if s.BinaryStamp == nil || *s.BinaryStamp != want || s.ExecutionStarted || s.StandbyState != "" || s.ClaimAttempted || s.NetworkClaiming || s.NetworkClaimed {
		t.Fatalf("spawn did not publish a pristine birth: %+v, stamp=%+v", s, s.BinaryStamp)
	}
	return &standbyFixture{h: h, s: s, api: filepath.Join(root, "run/api.sock"), vsock: vsock}
}

func (f *standbyFixture) serve(t *testing.T, fault func(standbyCall) int) {
	t.Helper()
	ln, err := net.Listen("unix", f.api)
	uffdMust(t, err)
	uffdMust(t, os.Chmod(f.api, 0600))
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		s, err := f.h.loadSlot(f.s.Index, nil)
		if err != nil {
			t.Error(err)
		}
		call := standbyCall{r.Method + " " + r.URL.Path, body, s}
		f.mu.Lock()
		f.calls = append(f.calls, call)
		f.mu.Unlock()
		if fault != nil {
			if status := fault(call); status != 0 {
				w.WriteHeader(status)
				return
			}
		}
		if r.URL.Path == "/vm/config" {
			config := f.vmConfig
			if config == "" {
				config = `{"network-interfaces":[],"vsock":{"guest_cid":3,"uds_path":"/vsock/vsock.sock"}}`
			}
			_, _ = io.WriteString(w, config)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	go func() { _ = server.Serve(ln) }()
	t.Cleanup(func() { _ = server.Close() })
}

func (f *standbyFixture) expectCalls(t *testing.T, want ...string) []standbyCall {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var got []string
	for _, call := range f.calls {
		got = append(got, call.request)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("monitor requests %v, want %v", got, want)
	}
	calls := f.calls
	f.calls = nil
	return calls
}

func (f *standbyFixture) checkDisposition(t *testing.T, standby string, started, alive bool) state {
	t.Helper()
	var out bytes.Buffer
	uffdMust(t, f.h.dispatchVerb(t.Context(), f.h.gid, "list", nil, nil, &out))
	var entries []firecracker.ListEntry
	uffdMust(t, json.Unmarshal(out.Bytes(), &entries))
	if len(entries) != 1 || entries[0].ID != f.s.ID || entries[0].Slot != f.s.Index || entries[0].Run != f.s.VMM ||
		entries[0].Alive != alive || entries[0].ExecutionStarted != started || entries[0].StandbyState != standby ||
		!bytes.Contains(out.Bytes(), []byte(`"executionStarted":`)) || !bytes.Contains(out.Bytes(), []byte(`"standbyState":`)) {
		t.Fatalf("list = %s, want standby=%q started=%t alive=%t", out.Bytes(), standby, started, alive)
	}
	s, err := f.h.loadSlot(f.s.Index, nil)
	uffdMust(t, err)
	return s
}

func (f *standbyFixture) dispatch(t *testing.T, verb string, args []string, input string) error {
	t.Helper()
	return f.h.dispatchVerb(t.Context(), f.h.gid, verb, args, func() ([]byte, error) { return []byte(input), nil }, io.Discard)
}

func (f *standbyFixture) checkSockets(t *testing.T, handedOff bool) {
	t.Helper()
	uid, gid, vsockMode := os.Geteuid(), os.Getegid(), uint32(0660)
	if handedOff {
		uid, gid, vsockMode = f.h.config.NodeUID, f.h.gid, 0600
	}
	for path, mode := range map[string]uint32{f.api: 0600, f.vsock: vsockMode} {
		var st unix.Stat_t
		uffdMust(t, unix.Stat(path, &st))
		if st.Mode&07777 != mode || int(st.Uid) != uid || int(st.Gid) != gid {
			t.Fatalf("%s ownership %d:%d/%o, want %d:%d/%o", path, st.Uid, st.Gid, st.Mode&07777, uid, gid, mode)
		}
	}
}

func assertClaimBudget(t *testing.T, s state) {
	t.Helper()
	want := &firecracker.DriveRateLimit{BytesPerSec: 5 << 20, OpsPerSec: 50}
	if !reflect.DeepEqual(s.SpawnConfiguration.DriveRateLimit, want) || !s.DriveFastRefillBytes || !s.DriveFastRefillOps {
		t.Fatalf("lost claim drive budget or pacing: %+v, fast=%t/%t", s.SpawnConfiguration.DriveRateLimit, s.DriveFastRefillBytes, s.DriveFastRefillOps)
	}
}

func (f *standbyFixture) driver(t *testing.T, sock string) *firecracker.Driver {
	t.Helper()
	oldUID := daemonTestServerUID
	daemonTestServerUID = uint32(os.Geteuid())
	t.Cleanup(func() { daemonTestServerUID = oldUID })
	t.Setenv(firecracker.HelperDaemonSocketEnv, sock)
	return &firecracker.Driver{Root: f.h.vms.Name(), Helper: "/test/helper"}
}

func TestStandbyPrepareClaimAndLiveVolume(t *testing.T) {
	f := newStandbyFixture(t)
	f.serve(t, nil)
	sock := f.daemon(t)
	driver := f.driver(t, sock)
	resp, output, err := rawDaemonRPC(sock, "boot", standbyBootArgs(f.s.VMM), nil)
	if err != nil || !resp.OK || len(output) != 0 {
		t.Fatalf("prepare: %+v %q %v", resp, output, err)
	}
	prepared := f.expectCalls(t, "PUT /snapshot/load", "PATCH /drives/rootfs", "PATCH /drives/vol0", "PATCH /drives/vol1", "PATCH /drives/ro0", "GET /vm/config")
	assertMonitorJSON(t, prepared[0].body, `{"mem_backend":{"backend_path":"/restore/snapshot.mem","backend_type":"File"},"resume_vm":false,"snapshot_path":"/restore/snapshot.state","track_dirty_pages":true}`)
	f.checkSockets(t, false)
	f.checkDisposition(t, "prepared", false, true)
	entries, err := driver.ListEntries(t.Context())
	if err != nil || len(entries) != 1 || entries[0].ExecutionStarted || entries[0].StandbyState != "prepared" {
		t.Fatalf("driver inventory: %+v %v", entries, err)
	}
	claim := firecracker.ClaimConfiguration{DriveRateLimit: &firecracker.DriveRateLimit{BytesPerSec: 5 << 20, OpsPerSec: 50}}
	uffdMust(t, driver.ClaimStandby(t.Context(), f.s.ID, f.s.Index, f.s.VMM, claim))
	calls := f.expectCalls(t, "PATCH /drives/rootfs", "PATCH /drives/vol0", "PATCH /drives/vol1", "PATCH /drives/ro0", "PATCH /vm")
	const limiter = `{"bandwidth":{"refill_time":100,"size":524288},"ops":{"refill_time":100,"size":5}}`
	for _, call := range calls[:4] {
		if call.before.StandbyState != "prepared" || call.before.ExecutionStarted || !call.before.ClaimAttempted {
			t.Fatalf("%s did not observe a fenced, still-prepared claim: %+v", call.request, call.before)
		}
		id := strings.TrimPrefix(call.request, "PATCH /drives/")
		assertMonitorJSON(t, call.body, `{"drive_id":"`+id+`","rate_limiter":`+limiter+`}`)
	}
	resume := calls[4]
	assertMonitorJSON(t, resume.body, `{"state":"Resumed"}`)
	if resume.before.StandbyState != "claiming" || resume.before.ExecutionStarted || !resume.before.ClaimAttempted {
		t.Fatalf("resume preceded durable consumption: %+v", resume.before)
	}
	assertClaimBudget(t, resume.before)
	f.checkSockets(t, true)
	s := f.checkDisposition(t, "", true, true)
	if s.ClaimAttempted {
		t.Fatal("completed boot retained the claim attempt fence")
	}
	assertClaimBudget(t, s)
	// A lower host ceiling must not discard the execution's short refill
	// interval, or replace its tighter workload rate during a live attach.
	policy := f.h.config
	policy.DriveRateLimit = &firecracker.TokenBucketLimit{BytesPerSec: 8 << 20, OpsPerSec: 80}
	var patch any
	uffdMust(t, switchVolume(s, 0, "/images/data", s.driveLimit(policy), func(_ context.Context, _, _ string, body any) error {
		patch = body
		return nil
	}, func(bool) error { return nil }, f.h.save))
	assertMonitorJSON(t, patch, `{"drive_id":"vol0","path_on_host":"/attachments/vol0","rate_limiter":`+limiter+`}`)
	if err := driver.ClaimStandby(t.Context(), s.ID, s.Index, s.VMM, claim); err == nil || firecracker.ClaimRejected(err) {
		t.Fatalf("duplicate claim: %v", err)
	}
	if err := f.dispatch(t, "boot", standbyBootArgs(f.s.VMM), ""); err == nil {
		t.Fatal("duplicate boot accepted")
	}
	f.checkDisposition(t, "", true, true)
	f.expectCalls(t)
}

func TestStandbyConcurrentClaimsConsumeOnce(t *testing.T) {
	f := newStandbyFixture(t)
	f.s.StandbyState = "prepared"
	f.s.SpawnConfiguration.DriveRateLimit = &firecracker.TokenBucketLimit{OpsPerSec: 20}
	uffdMust(t, f.h.save(f.s))
	f.serve(t, nil)
	sock := f.daemon(t)
	args := standbyClaimArgs(f.s.VMM)
	var results [2]bool
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			resp, out, err := rawDaemonRPC(sock, "claim-resume", args, nil)
			if err != nil || len(out) != 0 || !resp.OK && resp.Error == "" {
				t.Errorf("claim %d: %+v %q %v", i, resp, out, err)
			}
			results[i] = resp.OK
		})
	}
	wg.Wait()
	if results[0] == results[1] {
		t.Fatalf("expected exactly one successful claim: %v", results)
	}
	calls := f.expectCalls(t, "PATCH /drives/rootfs", "PATCH /drives/vol0", "PATCH /drives/vol1", "PATCH /drives/ro0", "PATCH /vm")
	s := f.checkDisposition(t, "", true, true)
	if calls[4].before.SpawnConfiguration.DriveRateLimit != nil || s.SpawnConfiguration.DriveRateLimit != nil {
		t.Fatal("an empty claim retained the previous workload's drive budget")
	}
	f.checkSockets(t, true)
}

func TestStandbyClaimClientDisconnect(t *testing.T) {
	f := newStandbyFixture(t)
	f.s.StandbyState = "prepared"
	uffdMust(t, f.h.save(f.s))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ack := make(chan struct{})
	f.serve(t, func(call standbyCall) int {
		if call.request == "PATCH /vm" {
			// Keep the daemon blocked on the monitor until the real driver
			// has closed its RPC connection without receiving a reply.
			cancel()
			select {
			case <-ack:
			case <-time.After(3 * time.Second):
				t.Error("claim client did not disconnect before monitor ACK")
			}
		}
		return 0
	})
	driver := f.driver(t, f.daemon(t))
	claim := func(ctx context.Context) error {
		return driver.ClaimStandby(ctx, f.s.ID, f.s.Index, f.s.VMM, firecracker.ClaimConfiguration{})
	}
	err := claim(ctx)
	close(ack)
	if !errors.Is(err, context.Canceled) || firecracker.ClaimRejected(err) {
		t.Fatalf("in-flight disconnect must be non-replayable: %v", err)
	}
	// Inventory takes the slot lock, so it observes the daemon's settlement.
	f.checkDisposition(t, "", true, true)
	f.checkSockets(t, true)
	if err := claim(t.Context()); err == nil || firecracker.ClaimRejected(err) {
		t.Fatalf("duplicate after disconnect: %v", err)
	}
	f.checkDisposition(t, "", true, true)
	f.expectCalls(t, "PATCH /drives/rootfs", "PATCH /drives/vol0", "PATCH /drives/vol1", "PATCH /drives/ro0", "PATCH /vm")
}

func TestStandbyBootRequiresExactBirthBeforeCleanup(t *testing.T) {
	f := newStandbyFixture(t)
	f.serve(t, nil)
	// The same ID and slot now hold an ordinary replacement. If a stale
	// request reaches geometry validation its cleanup will kill this birth.
	f.s.SnapshotID = "replacement"
	uffdMust(t, f.h.save(f.s))
	sock := f.daemon(t)
	run := f.s.VMM
	base := []string{"--id", f.s.ID, "--slot", "2", "--mode", "standby"}
	for _, args := range [][]string{
		base,
		append(slices.Clone(base), "--pid", strconv.Itoa(run.PID)),
		append(slices.Clone(base), "--start-ticks", strconv.FormatUint(run.StartTicks, 10)),
		standbyBootArgs(firecracker.RunIdentity{PID: run.PID + 1, StartTicks: run.StartTicks}),
		standbyBootArgs(firecracker.RunIdentity{PID: run.PID, StartTicks: run.StartTicks + 1}),
	} {
		resp, out, err := rawDaemonRPC(sock, "boot", args, nil)
		if err != nil || resp.OK || resp.Error == "" || len(out) != 0 {
			t.Fatalf("stale boot %v: %+v %q %v", args, resp, out, err)
		}
		f.checkDisposition(t, "", false, true)
	}
	f.expectCalls(t)
}

func TestLegacySlotEmitsExplicitDisposition(t *testing.T) {
	f := newStandbyFixture(t)
	atomicWriteFile(t, filepath.Join(f.h.slots.Name(), stateName(f.s.Index)), []byte(`{"id":"vm","slot":2}`))
	driver := f.driver(t, f.daemon(t))
	entries, err := driver.ListEntries(t.Context())
	if err != nil || len(entries) != 1 || entries[0].ID != "vm" || entries[0].Slot != 2 ||
		entries[0].ExecutionStarted || entries[0].StandbyState != "" {
		t.Fatalf("legacy slot did not produce explicit inventory: %+v, %v", entries, err)
	}
}

func TestOrdinaryBootWithoutBirthFlags(t *testing.T) {
	for _, mode := range []string{"cold", "load"} {
		t.Run(mode, func(t *testing.T) {
			f := newStandbyFixture(t)
			f.serve(t, nil)
			if mode == "cold" {
				f.s.SnapshotID = ""
				f.s.SpawnConfiguration.VCPUs, f.s.SpawnConfiguration.MemoryMiB = 1, 64
			}
			uffdMust(t, f.h.save(f.s))
			uffdMust(t, f.dispatch(t, "boot", []string{"--id", f.s.ID, "--slot", "2", "--mode", mode}, ""))
			f.checkDisposition(t, "", true, true)
			f.checkSockets(t, true)
		})
	}
}

func TestStandbyAdoptRefusesBeforeStaging(t *testing.T) {
	for _, disposition := range []string{"prepared", "claiming"} {
		t.Run(disposition, func(t *testing.T) {
			f := newStandbyFixture(t)
			f.s.StandbyState = disposition
			uffdMust(t, f.h.save(f.s))
			vm := filepath.Join(f.h.vms.Name(), f.s.ID)
			out := filepath.Join(vm, "out")
			uffdMust(t, os.Mkdir(out, 0700))
			home := t.TempDir()
			dest := filepath.Join(home, "snapshots/capture")
			uffdMust(t, os.MkdirAll(dest, 0700))
			f.h.config.NodeUID = os.Geteuid()
			var err error
			f.h.home, err = os.Open(home)
			uffdMust(t, err)
			source := filepath.Join(out, "snapshot.mem")
			uffdMust(t, os.WriteFile(source, []byte("capture"), 0600))
			err = f.dispatch(t, "adopt", []string{"--id", f.s.ID, "--slot", "2", "--snapshot", "capture"}, "")
			if err == nil || !strings.Contains(err.Error(), "standby") {
				t.Fatalf("adopt did not reject standby custody: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(vm, "staging")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("adopt created staging: %v", err)
			}
			if data, err := os.ReadFile(source); err != nil || string(data) != "capture" {
				t.Fatalf("adopt disturbed the capture: %q, %v", data, err)
			}
			f.checkDisposition(t, disposition, false, true)
		})
	}
}

func TestStandbyGeometry(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*state)
	}{
		{"non-template", func(s *state) { s.SnapshotID = "snapshot" }},
		{"UFFD", func(s *state) { s.UFFD = true }},
		{"networked", func(s *state) { s.AirGapped = false }},
		{"volume", func(s *state) { s.SpawnConfiguration.VolumePaths = []string{"/image"} }},
		{"sharedfs", func(s *state) { s.SpawnConfiguration.SharedFSSock = "/sharedfs.sock" }},
		{"no vsock", func(s *state) { s.SpawnConfiguration.Vsock = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStandbyFixture(t)
			f.serve(t, nil)
			s := f.s
			tc.change(&s)
			s.StandbyState = "prepared"
			uffdMust(t, f.h.save(s))
			err := f.dispatch(t, "claim-resume", standbyClaimArgs(s.VMM), "")
			if err == nil || rejectionOutput("claim-resume", err) != "" {
				t.Fatalf("invalid geometry accepted or proved replayable: %v", err)
			}
			f.checkDisposition(t, "prepared", false, true)
			s.StandbyState = ""
			uffdMust(t, f.h.save(s))
			if err := f.dispatch(t, "boot", standbyBootArgs(f.s.VMM), ""); err == nil {
				t.Fatal("invalid standby accepted")
			}
			f.checkDisposition(t, "", false, false)
			f.expectCalls(t)
		})
	}
}

func TestStandbyRejectsStaleBirthAndDuplicateExecution(t *testing.T) {
	f := newStandbyFixture(t)
	f.serve(t, nil)
	uffdMust(t, f.dispatch(t, "boot", standbyBootArgs(f.s.VMM), ""))
	f.expectCalls(t, "PUT /snapshot/load", "PATCH /drives/rootfs", "PATCH /drives/vol0", "PATCH /drives/vol1", "PATCH /drives/ro0", "GET /vm/config")
	sock := f.daemon(t)
	args := standbyClaimArgs(f.s.VMM)
	refuse := func(verb string, args []string, data string) {
		t.Helper()
		resp, out, err := rawDaemonRPC(sock, verb, args, []byte(data))
		if err != nil || resp.OK || resp.Error == "" || len(out) != 0 {
			t.Fatalf("%s %v: %+v %q %v, want refusal without proof", verb, args, resp, out, err)
		}
	}
	for i, replacement := range map[int]string{1: "other", 3: "1", 5: strconv.Itoa(f.s.VMM.PID + 1), 7: strconv.FormatUint(f.s.VMM.StartTicks+1, 10)} {
		bad := slices.Clone(args)
		bad[i] = replacement
		refuse("claim-resume", bad, "")
	}
	for i := 0; i < len(args); i += 2 {
		refuse("claim-resume", slices.Delete(slices.Clone(args), i, i+2), "")
	}
	refuse("claim-resume", append(slices.Clone(args), "--mode", "load"), "")
	refuse("claim-resume", args, `{"driveRateLimit":{"opsPerSec":1}}`)
	for _, standby := range []string{"prepared", "claiming"} {
		for _, started := range []bool{false, true} {
			s := f.s
			s.StandbyState, s.ExecutionStarted = standby, started
			uffdMust(t, f.h.save(s))
			for _, mode := range []string{"standby", "cold", "load"} {
				refuse("boot", append(slices.Clone(args), "--mode", mode), "")
			}
			refuse("resume", args[:4], "")
			if started || standby != "prepared" {
				refuse("claim-resume", args, "")
			}
			// Some combinations deliberately contradict the inventory
			// contract. Check the raw persisted record and exact live birth.
			got, err := f.h.loadSlot(s.Index, nil)
			uffdMust(t, err)
			alive, err := live(got.VMM)
			if err != nil || !alive || got.VMM != s.VMM || got.StandbyState != standby || got.ExecutionStarted != started {
				t.Fatalf("refusal disturbed standby custody: %+v, alive=%t err=%v", got, alive, err)
			}
		}
	}
	f.expectCalls(t)
}

func TestStandbyPreparationFailure(t *testing.T) {
	for _, failure := range []string{"unstamped", "binary", "socket mode", "load", "drive", "vsock", "save"} {
		t.Run(failure, func(t *testing.T) {
			f := newStandbyFixture(t)
			f.serve(t, func(call standbyCall) int {
				if call.request == "PATCH /vm" {
					t.Error("preparation dispatched resume")
				}
				if failure == "load" && call.request == "PUT /snapshot/load" || failure == "drive" && call.request == "PATCH /drives/ro0" || failure == "vsock" && call.request == "GET /vm/config" {
					return http.StatusBadRequest
				}
				return 0
			})
			switch failure {
			case "unstamped":
				f.s.BinaryStamp = nil
				uffdMust(t, f.h.save(f.s))
			case "binary":
				uffdMust(t, f.h.binary.Truncate(0))
			case "socket mode":
				uffdMust(t, os.Chmod(f.api, 0400))
			case "save":
				uffdMust(t, os.Mkdir(filepath.Join(f.h.slots.Name(), "2.json.tmp"), 0700))
			}
			if err := f.dispatch(t, "boot", standbyBootArgs(f.s.VMM), ""); err == nil {
				t.Fatal("failed preparation succeeded")
			}
			f.checkDisposition(t, "", false, false)
		})
	}
}

func TestStandbyClaimProofBoundaries(t *testing.T) {
	for _, tc := range []struct {
		failure, standby        string
		proof, resumed, started bool
	}{
		{"binary replacement", "prepared", true, false, false},
		{"policy", "prepared", true, false, false},
		{"drive", "prepared", true, false, false},
		{"socket mode", "prepared", false, false, false},
		{"socket and policy", "prepared", false, false, false},
		{"socket and binary", "prepared", false, false, false},
		{"attempt save", "prepared", false, false, false},
		{"claiming save", "prepared", false, false, false},
		{"resume", "claiming", false, true, false},
		{"lost resume ACK", "claiming", false, true, false},
		{"execution save", "claiming", false, true, false},
		{"vsock handoff", "", false, true, true},
		{"API handoff", "", false, true, true},
	} {
		t.Run(tc.failure, func(t *testing.T) {
			f := newStandbyFixture(t)
			f.s.StandbyState = "prepared"
			tmp := filepath.Join(f.h.slots.Name(), "2.json.tmp")
			f.serve(t, func(call standbyCall) int {
				switch {
				case tc.failure == "drive" && call.request == "PATCH /drives/ro0":
					return http.StatusBadRequest
				case tc.failure == "resume" && call.request == "PATCH /vm":
					return http.StatusBadRequest
				case tc.failure == "lost resume ACK" && call.request == "PATCH /vm":
					panic(http.ErrAbortHandler)
				case tc.failure == "claiming save" && call.request == "PATCH /drives/ro0",
					tc.failure == "execution save" && call.request == "PATCH /vm":
					if err := os.Mkdir(tmp, 0700); err != nil {
						t.Error(err)
					}
				}
				return 0
			})
			if tc.failure == "API handoff" {
				f.h.handoffAPI = func(*os.File, int, int) error { return unix.EIO }
			}
			sock := f.daemon(t)
			switch tc.failure {
			case "binary replacement":
				resp, _, err := rawDaemonRPC(sock, "boot", standbyBootArgs(f.s.VMM), nil)
				if err != nil || !resp.OK {
					t.Fatalf("before replacement: %+v %v", resp, err)
				}
				f.expectCalls(t, "PUT /snapshot/load", "PATCH /drives/rootfs", "PATCH /drives/vol0", "PATCH /drives/vol1", "PATCH /drives/ro0", "GET /vm/config")
				atomicWriteFile(t, f.h.binary.Name(), []byte("new executable"))
			case "policy":
				// This placement no longer satisfies the required guest CID.
				f.s.SpawnConfiguration.Vsock.GuestCID++
			case "socket mode", "socket and policy", "socket and binary":
				uffdMust(t, os.Chmod(f.api, 0660))
				if tc.failure == "socket and policy" {
					f.s.SpawnConfiguration.Vsock.GuestCID++
				}
				if tc.failure == "socket and binary" {
					uffdMust(t, f.h.binary.Truncate(0))
				}
			case "vsock handoff":
				uffdMust(t, os.Remove(f.vsock))
			}
			if tc.failure != "binary replacement" {
				uffdMust(t, f.h.save(f.s))
			}
			if tc.failure == "attempt save" {
				uffdMust(t, os.Mkdir(tmp, 0700))
			}
			args := standbyClaimArgs(f.s.VMM)
			resp, out, err := rawDaemonRPC(sock, "claim-resume", args, []byte(standbyClaimInput))
			var proof string
			if tc.proof {
				proof = firecracker.ClaimRejectionProof
			}
			if err != nil || resp.OK || resp.Error == "" || string(out) != proof {
				t.Fatalf("claim: %+v %q %v; want failure with output %q", resp, out, err, proof)
			}
			recorded := f.checkDisposition(t, tc.standby, tc.started, false)
			if tc.resumed {
				assertClaimBudget(t, recorded)
			}
			if tc.failure == "API handoff" {
				info, err := os.Stat(f.vsock)
				uffdMust(t, err)
				if !strings.Contains(resp.Error, unix.EIO.Error()) || info.Mode().Perm() != 0600 || owner(t, f.vsock) != f.h.config.NodeUID || owner(t, f.api) != os.Geteuid() {
					t.Fatalf("API failure did not follow completed vsock handoff: %+v, vsock mode %v", resp, info.Mode())
				}
			}
			var want []string
			if tc.failure == "drive" || tc.failure == "claiming save" || tc.resumed {
				want = []string{"PATCH /drives/rootfs", "PATCH /drives/vol0", "PATCH /drives/vol1", "PATCH /drives/ro0"}
			}
			if recorded.ClaimAttempted != (len(want) != 0 && !tc.started) {
				t.Fatalf("wrong durable claim fence: %+v", recorded)
			}
			if tc.resumed {
				want = append(want, "PATCH /vm")
			}
			f.expectCalls(t, want...)
			// A second caller cannot inherit the first caller's proof.
			resp, out, err = rawDaemonRPC(sock, "claim-resume", args, nil)
			if err != nil || resp.OK || len(out) != 0 {
				t.Fatalf("duplicate after failure: %+v %q %v", resp, out, err)
			}
			f.expectCalls(t)
		})
	}
}

func TestStandbyClaimReauthorizesCurrentSlotRange(t *testing.T) {
	f := newStandbyFixture(t)
	f.serve(t, nil)
	uffdMust(t, f.dispatch(t, "boot", standbyBootArgs(f.s.VMM), ""))
	err := f.h.withCustody(f.s.ID, f.s.Index, func(s state) error {
		// Model a narrower current policy after custody was established.
		original := f.h.config.Slots
		f.h.config.Slots = 1
		defer func() { f.h.config.Slots = original }()
		return f.h.claimResume(t.Context(), f.h.gid, s, s.VMM, nil)
	})
	if !errors.Is(err, errBootPolicyChanged) || rejectionOutput("claim-resume", err) != firecracker.ClaimRejectionProof {
		t.Fatalf("changed policy did not reject the prepared birth: %v", err)
	}
	f.checkDisposition(t, "prepared", false, false)
}

// Occupy the directory sync barrier before acknowledging the last monitor
// operation. The next atomic publication must wait behind us. Sync that
// rename ourselves and crash before the save can return to its caller.
func crashOnPublication(h *authority, gate *os.File) error {
	defer gate.Close()
	var signal [1]byte
	if _, err := io.ReadFull(gate, signal[:]); err != nil {
		return err
	}
	return h.slotSync.Sync(func() error {
		fd, err := unix.InotifyInit1(unix.IN_CLOEXEC)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if _, err := unix.InotifyAddWatch(fd, fdPath(int(h.slots.Fd())), unix.IN_MOVED_TO); err != nil {
			return err
		}
		if _, err := gate.Write(signal[:]); err != nil {
			return err
		}
		var event [512]byte
		if _, err := unix.Read(fd, event[:]); err != nil {
			return err
		}
		if err := h.slots.Sync(); err != nil {
			return err
		}
		return unix.Kill(os.Getpid(), unix.SIGKILL)
	})
}

// The child already owns the exclusive flock. Wait for a second helper to
// open that same lock file before killing the child, without timing sleeps.
func (f *standbyFixture) queueDuplicateClaim(t *testing.T) *net.UnixConn {
	t.Helper()
	conn := dialDaemonAdmissionTest(t, f.daemon(t))
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	uffdMust(t, err)
	events := os.NewFile(uintptr(fd), "slot lock events")
	defer events.Close()
	_, err = unix.InotifyAddWatch(fd, filepath.Join(f.h.slots.Name(), "2.lock"), unix.IN_OPEN)
	uffdMust(t, err)
	uffdMust(t, events.SetReadDeadline(time.Now().Add(2*time.Second)))
	writeDaemonAdmissionTest(t, conn, "claim-resume", standbyClaimArgs(f.s.VMM), nil)
	var event [512]byte
	_, err = events.Read(event[:])
	uffdMust(t, err)
	return conn
}

// Kill a separate helper process while the monitor is handling a request,
// or after successful publication but before the reply reaches the caller.
// No defers run; the same live birth and slot are then opened by the parent.
func TestStandbyHelperCrash(t *testing.T) {
	const marker = "CELLGLEN_TEST_STANDBY_CRASH"
	if verb := os.Getenv(marker); verb != "" {
		h := standbyAuthority(os.NewFile(3, "slots"), os.NewFile(4, "vms"), os.NewFile(5, "binary"))
		s, err := h.loadSlot(2, nil)
		uffdMust(t, err)
		args := standbyBootArgs(s.VMM)
		if verb == "claim-resume" {
			args = standbyClaimArgs(s.VMM)
		}
		if os.Getenv(marker+"_SAVE") == "1" {
			go func() {
				if err := crashOnPublication(h, os.NewFile(6, "gate")); err != nil {
					t.Error(err)
				}
			}()
		}
		uffdMust(t, h.dispatchVerb(t.Context(), h.gid, verb, args, func() ([]byte, error) { return []byte(standbyClaimInput), nil }, io.Discard))
		if os.Getenv(marker+"_AFTER") == "1" {
			uffdMust(t, unix.Kill(os.Getpid(), unix.SIGKILL))
		}
		t.Fatal("helper survived the crash point")
	}
	for _, tc := range []struct {
		name, verb, at, standby string
		save, started           bool
	}{
		{"load", "boot", "PUT /snapshot/load", "", false, false},
		{"verify", "boot", "GET /vm/config", "", false, false},
		{"prepared reply lost", "boot", "", "prepared", false, false},
		{"drive patch", "claim-resume", "PATCH /drives/vol1", "prepared", false, false},
		{"claiming save before resume", "claim-resume", "PATCH /drives/ro0", "claiming", true, false},
		{"resume unacknowledged", "claim-resume", "PATCH /vm", "claiming", false, false},
		{"execution save before handoff", "claim-resume", "PATCH /vm", "", true, true},
		{"handoff complete and reply lost", "claim-resume", "", "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStandbyFixture(t)
			if tc.verb == "claim-resume" {
				f.s.StandbyState = "prepared"
				uffdMust(t, f.h.save(f.s))
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStandbyHelperCrash$")
			cmd.Env = append(os.Environ(), marker+"="+tc.verb)
			if tc.at == "" {
				cmd.Env = append(cmd.Env, marker+"_AFTER=1")
			}
			cmd.ExtraFiles = []*os.File{f.h.slots, f.h.vms, f.h.binary}
			var gate, child *os.File
			if tc.save {
				var err error
				gate, child, err = requestSocket()
				uffdMust(t, err)
				defer gate.Close()
				cmd.Env = append(cmd.Env, marker+"_SAVE=1")
				cmd.ExtraFiles = append(cmd.ExtraFiles, child)
			}
			var log bytes.Buffer
			cmd.Stdout, cmd.Stderr = &log, &log
			var heldPatch chan struct{}
			if tc.verb == "claim-resume" && tc.standby == "prepared" {
				heldPatch = make(chan struct{}, 1)
			}
			ready := make(chan struct{})
			f.serve(t, func(call standbyCall) int {
				if call.request == tc.at {
					<-ready
					if heldPatch != nil {
						heldPatch <- struct{}{}
						<-ctx.Done() // no drive ACK before the helper dies
						return 0
					}
					if tc.save {
						var signal [1]byte
						if _, err := gate.Write(signal[:]); err != nil {
							t.Error(err)
						}
						if _, err := io.ReadFull(gate, signal[:]); err != nil {
							t.Error(err)
						}
						return 0
					}
					if err := cmd.Process.Kill(); err != nil {
						t.Error(err)
					}
				}
				return 0
			})
			uffdMust(t, cmd.Start())
			if child != nil {
				uffdMust(t, child.Close())
			}
			close(ready)
			var duplicate *net.UnixConn
			if heldPatch != nil {
				select {
				case <-heldPatch:
				case <-ctx.Done():
					t.Fatal("helper did not reach the interrupted drive PATCH")
				}
				duplicate = f.queueDuplicateClaim(t)
				uffdMust(t, cmd.Process.Kill())
			}
			err := cmd.Wait()
			var exit *exec.ExitError
			if ctx.Err() != nil || !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != unix.SIGKILL || log.Len() != 0 {
				t.Fatalf("helper crash: %v, output %q", err, log.String())
			}
			if duplicate != nil {
				cancel()
				resp, out, fd, err := firecracker.ReadHelperRPCResponse(duplicate)
				if fd != nil {
					fd.Close()
				}
				if err != nil || resp.OK || resp.Error == "" || len(out) != 0 || fd != nil {
					t.Fatalf("waiting duplicate received success or proof: %+v %q %v", resp, out, err)
				}
				f.expectCalls(t, "PATCH /drives/rootfs", "PATCH /drives/vol0", "PATCH /drives/vol1")
			}
			s := f.checkDisposition(t, tc.standby, tc.started, true)
			if s.ClaimAttempted != (tc.verb == "claim-resume" && !tc.started) {
				t.Fatalf("wrong claim attempt fence after crash: %+v", s)
			}
			f.checkSockets(t, tc.started && !tc.save)
			if tc.save && !tc.started {
				f.expectCalls(t, "PATCH /drives/rootfs", "PATCH /drives/vol0", "PATCH /drives/vol1", "PATCH /drives/ro0")
			}
			if tc.standby == "claiming" || tc.started {
				assertClaimBudget(t, s)
				err = f.dispatch(t, "claim-resume", standbyClaimArgs(s.VMM), "")
				if err == nil || rejectionOutput("claim-resume", err) != "" {
					t.Fatalf("replayed consumed claim or returned proof: %v", err)
				}
				if err := f.dispatch(t, "boot", standbyBootArgs(f.s.VMM), ""); err == nil {
					t.Fatal("rebooted a consumed standby")
				}
				f.checkDisposition(t, tc.standby, tc.started, true)
			}
		})
	}
}
