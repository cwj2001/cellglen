package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestDaemonStatsRPC(t *testing.T) {
	if os.Getegid() == 0 {
		t.Skip("daemon peer authentication requires a nonzero GID")
	}
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	atomicWriteFile(t, policyPath, []byte("allowed"))
	slots := t.TempDir()
	const sandboxID = "private-tenant-name"
	record, err := json.Marshal(state{ID: sandboxID, Index: 1, AirGapped: true})
	uffdMust(t, err)
	atomicWriteFile(t, filepath.Join(slots, "1.json"), record)

	var opened atomic.Int32
	srv := newDaemonServer(filepath.Join(shortSocketDir(t), "d.sock"), policyPath, nil)
	srv.lockPolicy = func(path string) (io.Closer, error) { return unprivLockPolicy(path, false) }
	srv.lockStatsPolicy = srv.lockPolicy
	srv.openAuth = func(*pidfdReaper) (*authority, error) {
		opened.Add(1)
		data, err := os.ReadFile(policyPath)
		if err != nil {
			return nil, err
		}
		uid := os.Geteuid()
		if string(data) != "allowed" {
			uid++
		}
		files, err := os.Open(slots)
		if err != nil {
			return nil, err
		}
		return &authority{slots: files, config: testDaemonConfig(uid), slotFileCheck: allowSlotFile}, nil
	}
	sock := startTestDaemonServer(t, srv)
	rpc := func(verb string, args []string, input []byte) (firecracker.HelperRPCResponse, []byte) {
		t.Helper()
		resp, out, err := rawDaemonRPC(sock, verb, args, input)
		uffdMust(t, err)
		return resp, out
	}
	assertUnavailable := func() {
		t.Helper()
		resp, out := rpc(firecracker.HelperStatsVerb, nil, nil)
		if resp.OK || resp.Error != "helper stats unavailable" || len(out) != 0 {
			t.Fatalf("unavailable stats: response=%+v, output=%q", resp, out)
		}
	}
	assertUnavailable() // A stats scrape cannot initialize authority.
	if resp, _ := rpc("list", nil, nil); !resp.OK {
		t.Fatalf("initialize authority: %+v", resp)
	}
	resp, out := rpc(firecracker.HelperStatsVerb, nil, nil)
	var got firecracker.HelperStats
	uffdMust(t, json.Unmarshal(out, &got))
	if !resp.OK || resp.HasFD || got.ActiveSlots != 1 || bytes.Contains(out, []byte(sandboxID)) {
		t.Fatalf("stats response=%+v, output=%q", resp, out)
	}
	// Custody changes made outside daemon RPCs are still reflected.
	uffdMust(t, os.Remove(filepath.Join(slots, "1.json")))
	resp, out = rpc(firecracker.HelperStatsVerb, nil, nil)
	uffdMust(t, json.Unmarshal(out, &got))
	if !resp.OK || got.ActiveSlots != 0 {
		t.Fatalf("stats missed external release: %+v, %q", resp, out)
	}
	for _, invalid := range []struct {
		args  []string
		input []byte
	}{{args: []string{"--slot", "1"}}, {input: []byte(`{}`)}} {
		resp, out := rpc(firecracker.HelperStatsVerb, invalid.args, invalid.input)
		if resp.OK || len(out) != 0 || resp.Error != "helper stats takes no arguments or input" {
			t.Fatalf("accepted stats payload: %+v, %q", resp, out)
		}
	}
	exclusive, err := unprivLockPolicy(policyPath, true)
	uffdMust(t, err)
	defer exclusive.Close()
	assertUnavailable()
	uffdMust(t, exclusive.Close())

	atomicWriteFile(t, policyPath, []byte("denied"))
	assertUnavailable() // Changed policy must not reuse the old peer UID.
	if opens := opened.Load(); opens != 1 {
		t.Fatalf("stats triggered authority changes: %d opens", opens)
	}
	srv.reloadOnSIGHUP()
	// Unauthorized peers are rejected before they can send a frame.
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
	uffdMust(t, err)
	defer conn.Close()
	uffdMust(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
	resp, out, fd, err := firecracker.ReadHelperRPCResponse(conn)
	if fd != nil {
		_ = fd.Close()
	}
	uffdMust(t, err)
	if resp.OK || !strings.Contains(resp.Error, "peer UID") || len(out) != 0 {
		t.Fatalf("unauthorized stats response=%+v, output=%q", resp, out)
	}
}

func TestDaemonStatsAdmission(t *testing.T) {
	if os.Getegid() == 0 {
		t.Skip("daemon peer authentication requires a nonzero GID")
	}
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	atomicWriteFile(t, policyPath, []byte("allowed"))
	slots := t.TempDir()
	srv := newDaemonServer(filepath.Join(shortSocketDir(t), "d.sock"), policyPath, nil)
	// Even one lifecycle permit must be enough to serve list while all
	// stats permits are held.
	srv.sem = make(chan struct{}, 1)
	srv.lockPolicy = func(path string) (io.Closer, error) { return unprivLockPolicy(path, false) }
	srv.openAuth = func(*pidfdReaper) (*authority, error) {
		files, err := os.Open(slots)
		if err != nil {
			return nil, err
		}
		return &authority{slots: files, config: testDaemonConfig(os.Geteuid()), slotFileCheck: allowSlotFile}, nil
	}
	entered := make(chan chan struct{})
	stop := make(chan struct{})
	srv.lockStatsPolicy = func(path string) (io.Closer, error) {
		proceed := make(chan struct{})
		select {
		case entered <- proceed:
		case <-stop:
			return nil, errStatsUnavailable
		}
		select {
		case <-proceed:
			return unprivLockPolicy(path, false)
		case <-stop:
			return nil, errStatsUnavailable
		}
	}
	sock := startTestDaemonServer(t, srv)
	t.Cleanup(func() { close(stop) })

	const timeout = 2 * time.Second
	request := func(verb string, args []string) *net.UnixConn {
		t.Helper()
		conn, err := (&net.Dialer{Timeout: timeout}).Dial("unix", sock)
		uffdMust(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		uffdMust(t, conn.SetDeadline(time.Now().Add(timeout)))
		uffdMust(t, firecracker.WriteHelperRPCRequest(conn, firecracker.HelperRPCRequest{Verb: verb, Args: args}, nil))
		return conn.(*net.UnixConn)
	}
	readResponse := func(conn *net.UnixConn) (firecracker.HelperRPCResponse, []byte) {
		t.Helper()
		defer conn.Close()
		resp, out, fd, err := firecracker.ReadHelperRPCResponse(conn)
		if fd != nil {
			_ = fd.Close()
		}
		uffdMust(t, err)
		// Wait for the server to finish handling the connection before
		// starting a new request that depends on the released permit.
		var trailing [1]byte
		if n, err := conn.Read(trailing[:]); n != 0 || err != io.EOF {
			t.Fatalf("expected EOF after response, got %d bytes, %v", n, err)
		}
		return resp, out
	}
	assertList := func() {
		t.Helper()
		if resp, _ := readResponse(request("list", nil)); !resp.OK {
			t.Fatalf("list: %+v", resp)
		}
	}
	assertList() // The stats path only uses an already initialized authority.

	const statsLimit = 16
	for round := range 2 {
		var clients [statsLimit]*net.UnixConn
		var release [statsLimit]chan struct{}
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		for i := range clients {
			var args []string
			if round == 0 && i == 0 {
				args = []string{"--slot", "1"}
			}
			clients[i] = request(firecracker.HelperStatsVerb, args)
			select {
			case release[i] = <-entered:
			case <-timer.C:
				t.Fatalf("round %d: stats request %d did not enter dispatch", round+1, i+1)
			}
		}
		resp, out := readResponse(request(firecracker.HelperStatsVerb, nil))
		if resp.OK || resp.Error != "helper stats unavailable" || len(out) != 0 {
			t.Fatalf("saturated stats: response=%+v, output=%q", resp, out)
		}
		assertList()

		for i, conn := range clients {
			// Release one at a time so an unrelated slot-index contention
			// error cannot mask whether dispatch actually finishes.
			close(release[i])
			resp, out := readResponse(conn)
			if round == 0 && i == 0 {
				if resp.OK || resp.Error != "helper stats takes no arguments or input" || len(out) != 0 {
					t.Fatalf("invalid stats: response=%+v, output=%q", resp, out)
				}
			} else if !resp.OK {
				t.Fatalf("admitted stats: response=%+v, output=%q", resp, out)
			}
		}
	}
}

func requireHelperStats(t *testing.T, h *authority, want firecracker.HelperStats) {
	t.Helper()
	var out bytes.Buffer
	uffdMust(t, h.telemetry.writeSnapshot(h, &out))
	var got firecracker.HelperStats
	uffdMust(t, json.Unmarshal(out.Bytes(), &got))
	if got != want {
		t.Fatalf("stats = %+v, want %+v", got, want)
	}
}

func TestHelperStatsTracksWarmPrepareUpdateAndCustody(t *testing.T) {
	h, f := slotNetworkFixture(t)
	h.telemetry = new(daemonTelemetry)
	p := testWarmPool(h, 1)
	p.refillOnce()
	want := firecracker.HelperStats{WarmPoolDepth: 1}
	requireHelperStats(t, h, want)

	plan := slotPlan(t, h)
	uffdMust(t, upSlot(h, "first", plan, io.Discard))
	if err := upSlot(h, "second", plan, io.Discard); err == nil {
		t.Fatal("prepared a busy slot")
	}
	want = firecracker.HelperStats{WarmPoolHits: 1, Prepare: 2, PrepareErrors: 1, ActiveSlots: 1}
	requireHelperStats(t, h, want)

	record, err := h.load(1)
	uffdMust(t, err)
	requireNFTInspection(t, h, record)
	h.netOps.updateSlotNS = func(_ int, plan egress.RulesetPlan, nat namespaceNATIR) error {
		_, err := lowerNamespaceIRNetlink(plan.IR, nat)
		return err
	}
	uffdMust(t, h.updateNet("first", 1, plan, io.Discard))
	want.NetUpdate = 1
	uffdMust(t, downSlot(h, "first"))
	want.Teardown, want.ActiveSlots = 1, 0
	requireHelperStats(t, h, want)

	// A missing warm namespace is a miss, not a hit merely because its key
	// was in the pool. The successful cold path still acquires custody.
	warmed, _ := p.warmOne(1)
	if !warmed {
		t.Fatal("did not stage a warm entry")
	}
	delete(f.ns, 1)
	delete(f.links, 1)
	uffdMust(t, upSlot(h, "second", plan, io.Discard))
	want.WarmPoolMisses, want.Prepare, want.ActiveSlots = 1, 3, 1
	requireHelperStats(t, h, want)

	warmed, _ = p.warmOne(2)
	if !warmed {
		t.Fatal("did not stage a warm entry to drain")
	}
	p.Close()
	requireHelperStats(t, h, want) // A drain changes depth, not lookup counters.
}

func TestHelperStatsTeardownErrorsCountOnceAcrossQueueAndInline(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	h.telemetry = new(daemonTelemetry)
	h.teardown = newAsyncTeardown(1, 1)
	defer h.teardown.Close(0)
	blocked, started := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(blocked) })
	defer release()
	uffdMust(t, h.teardown.Enqueue(3, func() error { close(started); <-blocked; return nil }, nil, nil))
	<-started

	plan := slotPlan(t, h)
	for i, id := range []string{"first", "second"} {
		slot := i + 1
		unlock, err := h.lockSlot(slot)
		uffdMust(t, err)
		err = h.up(id, slot, nil, plan, io.Discard)
		unlock()
		uffdMust(t, err)
	}
	h.netOps.deleteNetns = func(int) error { return io.ErrUnexpectedEOF }
	h.netOps.deleteVeth = func(int) error { return io.ErrClosedPipe }
	uffdMust(t, downSlot(h, "first")) // Queued, so failures happen after the RPC.
	want := firecracker.HelperStats{Prepare: 2, Teardown: 1, ActiveSlots: 1}
	requireHelperStats(t, h, want)
	// The queue is full, which runs the second teardown inline. Both kernel
	// operations fail but this remains one failed attempt, not two errors.
	err := h.withID("second", 2, func(s state) error { return h.down(s.ID, s.Index) })
	if !errors.Is(err, io.ErrUnexpectedEOF) || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("inline teardown discarded an error: %v", err)
	}
	want.Teardown, want.TeardownErrors, want.ActiveSlots = 2, 1, 0
	requireHelperStats(t, h, want)
	release()
	h.teardown.Close(0)
	want.TeardownErrors = 2
	requireHelperStats(t, h, want)
}

func TestHelperStatsKeepsBusyAndReapedSlotsUntilTeardown(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	h.telemetry = new(daemonTelemetry)
	uffdMust(t, upSlot(h, "tenant", slotPlan(t, h), io.Discard))
	reaper, err := newPidfdReaper()
	uffdMust(t, err)
	defer reaper.Close()
	cmd := exec.Command("cat")
	stdin, err := cmd.StdinPipe()
	uffdMust(t, err)
	defer stdin.Close()
	uffdMust(t, cmd.Start())
	pid := cmd.Process.Pid
	reaper.Watch(pid)
	defer func() {
		_ = stdin.Close()
		reaper.Close()
		if err := cmd.Wait(); err != nil {
			_ = cmd.Process.Release() // The reaper may already have collected it.
		}
	}()
	run, alive, err := firecracker.ProcessIdentity(pid)
	uffdMust(t, err)
	if !alive {
		t.Fatal("child exited before closing stdin")
	}
	record, err := h.load(1)
	uffdMust(t, err)
	record.VMM = run
	uffdMust(t, h.save(record))
	if err := downSlot(h, "tenant"); err == nil || !strings.Contains(err.Error(), "still live") {
		t.Fatalf("live slot was not busy: %v", err)
	}
	want := firecracker.HelperStats{Prepare: 1, Teardown: 1, TeardownErrors: 1, ActiveSlots: 1}
	requireHelperStats(t, h, want)
	uffdMust(t, stdin.Close())
	waitForNetwork(t, func() bool { return errors.Is(unix.Kill(pid, 0), unix.ESRCH) })
	requireHelperStats(t, h, want)
	uffdMust(t, downSlot(h, "tenant"))
	want.Teardown, want.ActiveSlots = 2, 0
	requireHelperStats(t, h, want)
}
