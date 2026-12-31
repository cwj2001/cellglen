package worker

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestPreviousRunProofDoesNotLeaseWriterAndFencesIdentityChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := openNumeric(t, filepath.Join(t.TempDir(), "node"), Guaranteed, 1<<30, numericReader())
		first := acquireResource(t, n, "reused", 50, 1<<20)
		livePID := uint32(os.Getpid())
		ticks, err := readProcessStartTicks(livePID)
		fcMust(t, err)
		fcMust(t, first.BeginNative())
		fcMust(t, first.Register(RunIdentity{PID: livePID, StartTicks: ticks}, "/pinned/native"))
		fcMust(t, first.Finish(true, true))
		next := acquireResource(t, n, "reused", 50, 1<<20)
		defer func() { fcMust(t, next.Finish(false, false)) }()

		writer, err := n.db.Conn(t.Context())
		fcMust(t, err)
		defer writer.Close()
		result := make(chan error, 1)
		go func() { result <- next.BeginNative() }()
		synctest.Wait()
		select {
		case err := <-result:
			if !errors.Is(err, errPreviousRun) {
				t.Fatalf("live original was not fenced: %v", err)
			}
		default:
			t.Fatal("procfs identity proof queued behind an unrelated writer")
		}

		// The same PID with a different birth tick proves the old receipt
		// ended. Replace the row while its admission is queued for the writer.
		_, err = writer.ExecContext(t.Context(), "UPDATE resident SET start_ticks=? WHERE sid=?", ticks+1, next.sid)
		fcMust(t, err)
		tx, err := writer.BeginTx(t.Context(), nil)
		fcMust(t, err)
		defer tx.Rollback()
		_, err = tx.Exec("UPDATE resident SET start_ticks=? WHERE sid=?", ticks, next.sid)
		fcMust(t, err)
		go func() { result <- next.BeginNative() }()
		synctest.Wait()
		fcMust(t, tx.Commit())
		fcMust(t, writer.Close())
		if err := <-result; !errors.Is(err, errPreviousRun) {
			t.Fatalf("intent used a stale receipt after the writer changed it: %v", err)
		}
		if id, err := next.previousRun(n.readHandle()); err != nil || id.PID != livePID || id.StartTicks != ticks {
			t.Fatalf("stale proof reset live custody: %+v, %v", id, err)
		}
	})
}

func TestCPUHeadroomUsesSeparatePhysicalAndQuotaDomains(t *testing.T) {
	now := time.Unix(1, 0)
	for _, tc := range []struct {
		name                      string
		busy, usage, user, system uint64
		claimCPU, expected        int64
	}{
		{"outside-busy-does-not-become-quota-usage", 100, 200000, 0, 0, 1000, 6000},
		{"starting-user-and-system-replaced-by-claim", 100, 200000, 15, 5, 2000, 8000},
		{"burst-above-claim-remains-background", 30, 300000, 18, 12, 2000, 7000},
		{"fractional-claim-ticks-round-down", 20, 200000, 10, 5, 1099, 7000},
		{"wide-claim-product", 20, 200000, 10, 5, 1 << 60, 7500},
		{"no-reservation", 20, 200000, 10, 5, 0, 6000},
		{"invalid-reservation", 20, 200000, 10, 5, -1, 6000},
		{"physical-affinity-bound-still-applies", 140, 100000, 0, 0, 1000, 2000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := &linuxSnapshot{at: now, domains: []cpuDomain{{path: "node", quota: 8000}}, runs: map[string]processCounters{"vm": {start: 1}}}
			current := &linuxSnapshot{at: now.Add(100 * time.Millisecond), busy: tc.busy, domains: []cpuDomain{{path: "node", quota: 8000, usage: tc.usage}}, runs: map[string]processCounters{"vm": {start: 1, user: tc.user, system: tc.system, claimCPU: tc.claimCPU}}}
			got := cpuHeadroom(resourceFrame{capacity: 8000}, current, old, 16000)
			if got.err != nil || got.freeCPU != tc.expected {
				t.Fatalf("free=%d error=%v, want %d", got.freeCPU, got.err, tc.expected)
			}
		})
	}
}

func TestInvalidStartingCountersNeverEarnCPUCredits(t *testing.T) {
	now := time.Unix(1, 0)
	for _, tc := range []struct {
		name          string
		before, after processCounters
	}{
		{"pid-reuse", processCounters{start: 1}, processCounters{start: 2, user: 20, guest: 20}},
		{"counter-reset", processCounters{start: 1, user: 20, guest: 20}, processCounters{start: 1, user: 10, guest: 10}},
		{"system-reset", processCounters{start: 1, system: 1}, processCounters{start: 1, user: 2, guest: 1}},
		{"delta-overflow", processCounters{start: 1}, processCounters{start: 1, user: ^uint64(0), system: 2, guest: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.after.claimCPU = 1000
			old := &linuxSnapshot{at: now, domains: []cpuDomain{{path: "node", quota: 4000}}, runs: map[string]processCounters{"vm": tc.before}}
			current := &linuxSnapshot{at: now.Add(100 * time.Millisecond), busy: 20, domains: []cpuDomain{{path: "node", quota: 4000, usage: 200000}}, runs: map[string]processCounters{"vm": tc.after}}
			frame := cpuHeadroom(resourceFrame{capacity: 4000}, current, old, 8000)
			if frame.err != nil || frame.reason != "" || frame.guestCreditReason == "" || frame.freeCPU != 2000 {
				t.Fatalf("invalid counter credited CPU or lost reason: %+v", frame)
			}
		})
	}
	old := &linuxSnapshot{at: now, busy: 100, domains: []cpuDomain{{path: "node", quota: 4000, usage: 100}}}
	current := &linuxSnapshot{at: now.Add(100 * time.Millisecond), busy: 99, domains: []cpuDomain{{path: "node", quota: 4000, usage: 200}}}
	if frame := cpuHeadroom(resourceFrame{}, current, old, 8000); frame.err == nil {
		t.Fatal("host counter reset minted idle")
	}
	current.busy = 101
	current.domains[0].usage = 99
	if frame := cpuHeadroom(resourceFrame{}, current, old, 8000); frame.err == nil {
		t.Fatal("cgroup counter reset minted idle")
	}
}

func TestStartingCreditAggregateOverflow(t *testing.T) {
	old := &linuxSnapshot{at: time.Unix(1, 0), runs: make(map[string]processCounters)}
	current := &linuxSnapshot{at: old.at.Add(time.Second), runs: make(map[string]processCounters)}
	for i := range 21 {
		old.runs[strconv.Itoa(i)] = processCounters{start: 1}
		current.runs[strconv.Itoa(i)] = processCounters{start: 1, user: 1<<63 - 1, claimCPU: 1<<63 - 1}
	}
	if frame := cpuHeadroom(resourceFrame{}, current, old, 4000); frame.err == nil {
		t.Fatal("overflowing aggregate credit accepted")
	}
}

func TestStartingCreditToleratesGuestSkew(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	now := time.Now()
	old := &linuxSnapshot{at: now.Add(-100 * time.Millisecond), runs: map[string]processCounters{
		"reset":  {start: 1, user: 1, guest: 1},
		"skewed": {start: 2, user: 20, guest: 20},
	}}
	current := &linuxSnapshot{at: now, busy: 20, runs: map[string]processCounters{
		"reset":  {start: 1, user: 5, guest: 0, claimCPU: 1000},
		"skewed": {start: 2, user: 21, guest: 22, claimCPU: 1000},
	}}
	n.mu.Lock()
	frame := cpuHeadroom(n.frame, current, old, 4000)
	n.frame = frame
	n.publishCapacityLocked()
	n.mu.Unlock()

	// Both runs earn their adjusted CPU deltas, independent of raw guest time.
	if frame.err != nil || frame.reason != "" || frame.guestCreditReason != "" || frame.freeCPU != 2500 {
		t.Fatalf("mixed guest counters: %+v", frame)
	}
	if a := n.AdmissionWithDisk(2500, 1<<20, 0, 0); !a.Accepting || a.Reason != "" || a.AvailableCPU != 2500 {
		t.Fatalf("guest skew closed admission: %+v", a)
	}
	if p := n.ObservePlacementCapacity(t.Context()); p.Capacity.Availability != "available" || p.ResourceSequence == 0 || p.Capacity.AvailableCPUMilli != 2500 {
		t.Fatalf("guest skew invalidated placement: %+v", p)
	}
	if m, ok := n.ObservePhysicalMemory(t.Context()); !ok || m.AvailableBytes <= 0 {
		t.Fatalf("guest skew hid physical memory: %+v, ok=%t", m, ok)
	}
	if s := n.Status(); s.Reason != "" {
		t.Fatalf("advisory guest skew leaked into status: %q", s.Reason)
	}
}

func TestGuestCreditAggregateBoundaries(t *testing.T) {
	now := time.Unix(1, 0)
	for _, tc := range []struct {
		name        string
		busy, usage uint64
		management  bool
		rejected    bool
		wantFree    int64
	}{
		{"equal", 10, 100_000, false, false, 4000},
		{"one-tick-over-host", 9, 100_000, false, true, 3000},
		{"one-microsecond-over-cgroup", 10, 99_999, false, true, 3000},
		{"management-stays-busy", 10, 20_000, true, false, 3800},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := &linuxSnapshot{at: now, runs: map[string]processCounters{"vm": {start: 1}}, domains: []cpuDomain{
				{path: "child", quota: 4000, excludeStartingGuest: tc.management},
				{path: "parent", quota: 4000},
			}}
			current := &linuxSnapshot{at: now.Add(100 * time.Millisecond), busy: tc.busy,
				runs: map[string]processCounters{"vm": {start: 1, user: 10, guest: 10, claimCPU: 1000}},
				domains: []cpuDomain{
					{path: "child", quota: 4000, usage: tc.usage, excludeStartingGuest: tc.management},
					{path: "parent", quota: 4000, usage: 100_000},
				},
			}
			frame := cpuHeadroom(resourceFrame{capacity: 4000}, current, old, 4000)
			if frame.err != nil || frame.reason != "" || frame.freeCPU != tc.wantFree ||
				(frame.guestCreditReason != "") != tc.rejected || (frame.current == nil) != tc.rejected {
				t.Fatalf("want free=%d rejected=%t, got %+v", tc.wantFree, tc.rejected, frame)
			}
		})
	}
}

func TestGuestCreditRejectionSurvivesConcurrentFinish(t *testing.T) {
	n, r := diagnosticResourcePool(t)
	start := func(sid string, pid uint32) *StartupClaim {
		c := acquireResource(t, n, sid, 1000, 1<<20)
		fcMust(t, c.BeginNative())
		fcMust(t, c.Register(RunIdentity{PID: pid, StartTicks: 1}, "/pinned/native"))
		return c
	}
	departing, staying := start("departing", 2), start("staying", 3)
	defer finishResource(t, staying, true, true)
	n.observeSample() // establish both births
	r.mu.Lock()
	r.hostTicks, r.usageUS, r.guestTicks = 10, 100_000, 6 // twelve ticks together, six after Finish
	r.mu.Unlock()

	// Pause publication at the ledger probe, after sampling both runs.
	db := n.readHandle()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(t.Context())
	fcMust(t, err)
	waits := db.Stats().WaitCount
	published := make(chan struct{})
	go func() { n.observeSample(); close(published) }()
	defer func() { conn.Close(); <-published }()
	waitBatchCondition(t, func() bool { return db.Stats().WaitCount > waits })
	finishResource(t, departing, true, true)
	fcMust(t, conn.Close())
	<-published

	n.mu.Lock()
	frame := n.frame
	n.mu.Unlock()
	if frame.err != nil || frame.reason != "" || frame.guestCreditReason == "" || frame.current != nil || frame.freeCPU != 3000 {
		t.Fatalf("Finish resurrected rejected credit: %+v", frame)
	}
	if r.old.runs[departing.sid].guest != 6 || r.old.runs[staying.sid].guest != 6 {
		t.Fatalf("publication changed the sampler baseline: %+v", r.old.runs)
	}
	n.observeSample()
	if s := n.Status(); s.Reason != "" || s.AvailableCPU != 3600 {
		t.Fatalf("next interval lost the remaining run's valid credit: %+v", s)
	}
}

func TestNativeRunIdentityRejectsReuseForeignUIDAndExecutable(t *testing.T) {
	// A real host subprocess and real /proc counters; no guest, Node or CLI operation.
	command := exec.Command("/bin/sleep", "10")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { command.Process.Kill(); command.Wait() }()
	pid := uint32(command.Process.Pid)
	c, err := readProcessCounters(pid)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := newLinuxResourceReader()
	if err != nil {
		t.Skip("local host does not expose supported unified accounting: " + err.Error())
	}
	id := RunIdentity{PID: pid, StartTicks: c.start, UID: uint32(os.Getuid())}
	if _, err := reader.validate(id, "/bin/sleep"); err != nil {
		t.Fatal(err)
	}
	id.StartTicks++
	if _, err := reader.validate(id, "/bin/sleep"); err == nil {
		t.Fatal("reused PID/start accepted")
	}
	id.StartTicks = c.start
	id.UID++
	if _, err := reader.validate(id, "/bin/sleep"); err == nil {
		t.Fatal("foreign UID accepted")
	}
	id.UID = uint32(os.Getuid())
	if _, err := reader.validate(id, "/bin/true"); err == nil {
		t.Fatal("foreign executable accepted")
	}
	assignedCgroup := reader.cgroup
	reader.cgroup = t.TempDir()
	if _, err := reader.validate(id, "/bin/sleep"); err == nil {
		t.Fatal("unavailable assigned cgroup membership accepted")
	}
	reader.cgroup = assignedCgroup
	if err := command.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	command.Wait()
	if _, err := reader.validate(id, "/bin/sleep"); err == nil {
		t.Fatal("exited run accepted")
	}
}

func TestPIDCoordinateProofRequiresOneMatchingNStgid(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		want         bool
	}{
		{"same-namespace", "Name:\tworker\nNStgid:\t123\nNSpid:\t123\n", true},
		{"missing", "Name:\tworker\n", false},
		{"wrong-pid", "NStgid:\t124\n", false},
		{"nested-equal-numbers", "NStgid:\t123\t123\n", false},
		{"nested-different-numbers", "NStgid:\t456\t123\n", false},
		{"empty", "NStgid:\n", false},
		{"duplicate", "NStgid:\t123\nNStgid:\t123\n", false},
		{"zero", "NStgid:\t0\n", false},
		{"signed", "NStgid:\t+123\n", false},
		{"malformed", "NStgid:\t123x\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := samePIDCoordinates([]byte(tc.status), 123); got != tc.want {
				t.Fatalf("same PID coordinates=%t, want %t", got, tc.want)
			}
		})
	}
}

func TestAssignedCgroupThreadMembershipIsExactAndFresh(t *testing.T) {
	group := t.TempDir()
	path := filepath.Join(group, "cgroup.threads")
	for _, tc := range []struct {
		name, members string
		want, bad     bool
	}{
		{"exact", "12\n123\n456\n", true, false},
		{"prefix-is-not-leader", "1234\n12345\n", false, false},
		{"suffix-is-not-leader", "9123\n", false, false},
		{"duplicate-kernel-members", "0\n123\n123\n", true, false},
		{"leader-moved", "12\n456\n", false, false},
		{"empty", "", false, false},
		{"partial-line", "123", false, true},
		{"invalid-relevant-line", "123x\n", false, true},
		{"invalid-trailing-data", "123\ninvalid\n", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.members), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := cgroupHasThread(group, 123)
			if (err != nil) != tc.bad || got != tc.want {
				t.Fatalf("member=%t error=%v, want member=%t malformed=%t", got, err, tc.want, tc.bad)
			}
		})
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := cgroupHasThread(group, 123); err == nil {
		t.Fatal("missing kernel membership read accepted")
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := cgroupHasThread(group, 123); err == nil {
		t.Fatal("unreadable kernel membership source accepted")
	}
}

func TestProcNumericFixtureRejectsInvalidGuestCounters(t *testing.T) {
	fields := make([]string, 41)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = "S"
	fields[11] = "30"
	fields[12] = "10"
	fields[19] = "123"
	fields[40] = "20"
	path := filepath.Join(t.TempDir(), "stat")
	if err := os.WriteFile(path, []byte("42 (native vm) "+strings.Join(fields, " ")), 0600); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	counters, err := parseProcessCounters(b)
	if err != nil || counters.start != 123 || counters.user != 30 || counters.system != 10 || counters.guest != 20 {
		t.Fatalf("numeric proc fixture rejected: %+v %v", counters, err)
	}
	fields[40] = "41"
	if c, err := parseProcessCounters([]byte("42 (native vm) " + strings.Join(fields, " "))); err != nil || c.guest != 41 {
		t.Fatalf("KVM guest skew rejected: %+v %v", c, err)
	}
	for _, guest := range []string{"-1", "invalid", "18446744073709551616"} {
		fields[40] = guest
		if _, err = parseProcessCounters([]byte("42 (native vm) " + strings.Join(fields, " "))); err == nil {
			t.Fatal("invalid guest CPU counter accepted")
		}
	}
}

func TestParseProcessStartTicksToleratesKVMGuestSkew(t *testing.T) {
	fields := make([]string, 41)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = "S"
	fields[11] = "30"
	fields[12] = "10"
	fields[19] = "123456"
	// Linux KVM guest_time can exceed adjusted utime+stime by 1-2 ticks.
	fields[40] = "41"
	got, err := parseProcessStartTicks([]byte("42 (firecracker) " + strings.Join(fields, " ")))
	if err != nil || got != 123456 {
		t.Fatalf("parseProcessStartTicks rejected valid live KVM stat: got=%d err=%v", got, err)
	}
	for _, state := range []string{"Z", "X"} {
		fields[0] = state
		if _, err := parseProcessStartTicks([]byte("42 (firecracker) " + strings.Join(fields, " "))); err == nil {
			t.Fatalf("parseProcessStartTicks accepted exited state %q", state)
		}
	}
	fields[0] = "S"
	fields[19] = "0"
	if _, err := parseProcessStartTicks([]byte("42 (firecracker) " + strings.Join(fields, " "))); err == nil {
		t.Fatal("parseProcessStartTicks accepted zero start ticks")
	}
}

func TestMissingCgroupLimitRequiresKernelControllerInheritanceProof(t *testing.T) {
	parent := t.TempDir()
	child := filepath.Join(parent, "child")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readCgroupLimit(child, "cpu", "cpu.max"); err == nil {
		t.Fatal("missing controller accounting silently became unlimited")
	}
	control := filepath.Join(parent, "cgroup.subtree_control")
	if err := os.WriteFile(control, []byte("memory io"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, inherited, err := readCgroupLimit(child, "cpu", "cpu.max"); err != nil || !inherited {
		t.Fatal("disabled child controller did not inherit ancestor accounting")
	}
	if err := os.WriteFile(control, []byte("cpu memory io"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readCgroupLimit(child, "cpu", "cpu.max"); err == nil {
		t.Fatal("enabled controller with missing quota silently became unlimited")
	}
	if err := os.WriteFile(filepath.Join(child, "cpu.max"), []byte("200000 100000"), 0600); err != nil {
		t.Fatal(err)
	}
	if text, inherited, err := readCgroupLimit(child, "cpu", "cpu.max"); err != nil || inherited || text != "200000 100000" {
		t.Fatal("finite assigned quota was ignored")
	}
}
