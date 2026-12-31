package worker

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// numericResources feeds cumulative OS-shaped numeric counters into the production
// CPU computation. It does not return preselected admission verdicts.
type numericResources struct {
	mu                             sync.Mutex
	hostTicks, usageUS, guestTicks uint64 // work per 100ms observation
	available, total               int64
	old                            *linuxSnapshot
	invalid                        bool
	stale                          bool
}

func (r *numericResources) validate(id RunIdentity, executable string) (executableIdentity, error) {
	if id.PID <= 1 || id.StartTicks == 0 || executable != "/pinned/native" {
		return executableIdentity{}, errors.New("invalid numeric fixture identity")
	}
	return executableIdentity{device: 1, inode: 2}, nil
}
func (r *numericResources) sample(now time.Time, starting map[string]*startingRun) resourceFrame {
	r.mu.Lock()
	defer r.mu.Unlock()
	frame := resourceFrame{at: now, capacity: 4000, memoryEnvelope: memoryEnvelope{memory: r.available, memoryTotal: r.total}}
	if r.stale {
		frame.at = now.Add(-time.Second)
	}
	current := &linuxSnapshot{at: time.Unix(1, 0), domains: []cpuDomain{{path: "assigned", quota: 4000}}, runs: make(map[string]processCounters)}
	if r.old != nil {
		current.at = r.old.at.Add(100 * time.Millisecond)
		current.busy = r.old.busy
		current.domains[0].usage = r.old.domains[0].usage
	}
	current.busy += r.hostTicks
	current.domains[0].usage += r.usageUS
	for sid, run := range starting {
		c := processCounters{start: run.identity.StartTicks}
		if r.old != nil {
			c = r.old.runs[sid]
			c.start = run.identity.StartTicks
		}
		c.claimCPU = run.claimCPU
		c.user += r.guestTicks
		c.guest += r.guestTicks
		current.runs[sid] = c
	}
	if r.invalid {
		frame.err = errors.New("OS counters unavailable")
		return frame
	}
	previous := r.old
	r.old = current
	return cpuHeadroom(frame, current, previous, 8000)
}
func numericReader() *numericResources {
	return &numericResources{available: 16 << 30, total: 32 << 30}
}
func openNumeric(t *testing.T, dir string, mode MemoryPolicy, pool int64, r *numericResources) *NodeResources {
	t.Helper()
	n, err := openNodeResources(NodeResourceConfig{StateDir: dir, MemoryPolicy: mode, MemoryPoolBytes: pool}, r, 5*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Reason == "" })
	return n
}
func waitResource(t *testing.T, n *NodeResources, predicate func(NodeResourceStatus) bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if predicate(n.Status()) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("resource state did not converge: %+v", n.Status())
}
func acquireResource(t *testing.T, n *NodeResources, sid string, cpu, memory int64) *StartupClaim {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := n.Acquire(ctx, sid, "/owned/home", cpu, memory)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func finishResource(t *testing.T, c *StartupClaim, owned, ready bool) {
	t.Helper()
	if err := c.Finish(owned, ready); err != nil {
		t.Fatal(err)
	}
}

func TestNodeAuthorityExcludesSecondProcessScopeAndSharesTemplates(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	n := openNumeric(t, dir, Guaranteed, 8<<30, numericReader())
	if other, err := openNodeResources(NodeResourceConfig{StateDir: dir}, numericReader(), time.Millisecond); err == nil {
		other.Close()
		t.Fatal("second authority accepted same persistent scope")
	}
	a := &Worker{resources: n}
	b := &Worker{resources: n}
	c := acquireResource(t, a.resources, "first", 4000, 1<<30)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := b.resources.Acquire(ctx, "second", "/owned/home", 1000, 1<<30); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("template escaped shared CPU: %v", err)
	}
	independent := openNumeric(t, filepath.Join(t.TempDir(), "other-node"), Guaranteed, 8<<30, numericReader())
	d := acquireResource(t, independent, "independent", 4000, 1<<30)
	finishResource(t, d, false, false)
	finishResource(t, c, false, false)
}

func TestStartupGuestActualIsReplacedByForecastReadyWorkIsBackground(t *testing.T) {
	r := numericReader()
	r.hostTicks = 20
	r.usageUS = 200000
	n := openNumeric(t, filepath.Join(t.TempDir(), "node"), Guaranteed, 8<<30, r)
	c := acquireResource(t, n, "starting", 2000, 1<<30)
	if err := c.BeginNative(); err != nil {
		t.Fatal(err)
	}
	if err := c.Register(RunIdentity{PID: 2, StartTicks: 1}, "/pinned/native"); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.hostTicks = 20
	r.usageUS = 200000
	r.guestTicks = 20
	r.mu.Unlock()
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.AvailableCPU == 4000 })
	d := acquireResource(t, n, "overlap", 2000, 1<<30)
	if n.Status().ClaimedCPU != 4000 {
		t.Fatal("weighted forecast claims not retained")
	}
	finishResource(t, d, false, false)
	finishResource(t, c, true, true)
	if s := n.Status(); s.AvailableCPU != 2000 || s.ClaimedCPU != 0 {
		t.Fatalf("Ready release did not atomically reclassify latest frame: %+v", s)
	}
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.AvailableCPU == 2000 })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := n.Acquire(ctx, "ready-busy", "/owned/home", 3000, 1<<30); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Ready guest CPU was ignored: %v", err)
	}
	// External relief alone, without another claim release, wakes the waiting queue.
	result := make(chan *StartupClaim, 1)
	failure := make(chan error, 1)
	go func() {
		c, err := n.Acquire(context.Background(), "pressure-relief", "/owned/home", 3000, 1<<30)
		if err != nil {
			failure <- err
		} else {
			result <- c
		}
	}()
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 1 })
	r.mu.Lock()
	r.hostTicks = 0
	r.usageUS = 0
	r.guestTicks = 0
	r.mu.Unlock()
	select {
	case c := <-result:
		finishResource(t, c, false, false)
	case err := <-failure:
		t.Fatal(err)
	case <-time.After(time.Second):
		t.Fatal("external pressure relief did not wake waiter")
	}
}

func TestFIFOWeightedClaimsCancellationAndNoBarging(t *testing.T) {
	n := openNumeric(t, filepath.Join(t.TempDir(), "node"), Guaranteed, 8<<30, numericReader())
	holder := acquireResource(t, n, "holder", 3000, 1<<30)
	ctx, cancel := context.WithCancel(context.Background())
	head := make(chan error, 1)
	go func() { _, err := n.Acquire(ctx, "head", "/owned/home", 2000, 1<<30); head <- err }()
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 1 })
	tail := make(chan *StartupClaim, 1)
	go func() {
		c, err := n.Acquire(context.Background(), "tail", "/owned/home", 1000, 1<<30)
		if err == nil {
			tail <- c
		}
	}()
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 2 })
	select {
	case <-tail:
		t.Fatal("small demand barged past FIFO head")
	default:
	}
	cancel()
	if err := <-head; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	select {
	case c := <-tail:
		finishResource(t, c, false, false)
	case <-time.After(time.Second):
		t.Fatal("cancelled head stranded next waiter")
	}
	finishResource(t, holder, false, false)
	finishResource(t, holder, false, false)
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.ClaimedCPU == 0 && s.PendingMemoryBytes == 0 })
	canceled, stop := context.WithCancel(context.Background())
	stop()
	if _, err := n.Acquire(canceled, "canceled", "/owned/home", 1000, 1<<30); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := n.Acquire(context.Background(), "impossible", "/owned/home", 5000, 1<<30); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatal(err)
	}
}

func TestGuaranteedMaximumRAMSurvivesDirtyRestartAndConfirmedRemoval(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	r := numericReader()
	n := openNumeric(t, dir, Guaranteed, 0, r)
	a := acquireResource(t, n, "resident-a", 1000, 6<<30)
	finishResource(t, a, true, true)
	b := acquireResource(t, n, "resident-b", 1000, 6<<30)
	finishResource(t, b, true, true)
	if _, err := n.Acquire(context.Background(), "pool-full", "/owned/home", 1000, 1<<30); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	dirty := numericReader()
	dirty.available = 6 << 30
	restarted := openNumeric(t, dir, Guaranteed, 0, dirty)
	status := restarted.Status()
	if status.MemoryPoolBytes != 12<<30 || status.CommittedMemoryBytes != 12<<30 {
		t.Fatalf("restart lost/double-debited promises: %+v", status)
	}
	if _, err := restarted.Acquire(context.Background(), "still-full", "/owned/home", 1000, 1<<30); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatal(err)
	}
	if err := restarted.ConfirmAbsent("resident-a", "/foreign/home"); err == nil {
		t.Fatal("foreign owner released reservation")
	}
	if err := restarted.ConfirmAbsent("resident-a", "/owned/home"); err != nil {
		t.Fatal(err)
	}
	c := acquireResource(t, restarted, "after-remove", 1000, 1<<30)
	finishResource(t, c, false, false)
	if restarted.Status().CommittedMemoryBytes != 6<<30 {
		t.Fatal("confirmed absence did not free exactly one commitment")
	}
	if err := restarted.ConfirmAbsent("resident-a", "/owned/home"); err != nil {
		t.Fatal(err)
	}
}

func TestStaleObservationAndAssignedLimitShrinkDoNotMintCapacity(t *testing.T) {
	r := numericReader()
	n := openNumeric(t, filepath.Join(t.TempDir(), "node"), Guaranteed, 8<<30, r)
	c := acquireResource(t, n, "resident", 1000, 1<<30)
	finishResource(t, c, true, true)
	r.mu.Lock()
	r.total = 8 << 30
	r.mu.Unlock()
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Reason != "" })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := n.Acquire(ctx, "shrunk", "/owned/home", 1000, 1<<30); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if n.Status().CommittedMemoryBytes != 1<<30 {
		t.Fatal("limit shrink erased existing promise")
	}
	r.mu.Lock()
	r.total = 32 << 30
	r.invalid = true
	r.mu.Unlock()
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Reason == "OS counters unavailable" })
	ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel2()
	if _, err := n.Acquire(ctx2, "unknown-counters", "/owned/home", 1000, 1<<30); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestMemoryPolicySwitchRequiresDrainingEvenUnchargedBestEffortResidents(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	n := openNumeric(t, dir, MeasuredHeadroom, 8<<30, numericReader())
	c := acquireResource(t, n, "idle-overcommit", 1000, 1<<30)
	finishResource(t, c, true, true)
	if s := n.Status(); s.CommittedMemoryBytes != 0 || s.TrackedResidents != 1 {
		t.Fatalf("best-effort resident metadata lost: %+v", s)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if changed, err := openNodeResources(NodeResourceConfig{StateDir: dir, MemoryPolicy: Guaranteed}, numericReader(), time.Millisecond); err == nil {
		changed.Close()
		t.Fatal("uncharged best-effort resident permitted guarantee mode switch")
	}
	recovered := openNumeric(t, dir, MeasuredHeadroom, 0, numericReader())
	if s := recovered.Status(); s.TrackedResidents != 1 || s.CommittedMemoryBytes != 0 {
		t.Fatal("rejected mode switch changed durable metadata")
	}
	if err := recovered.ConfirmAbsent("idle-overcommit", "/owned/home"); err != nil {
		t.Fatal(err)
	}
	recovered.Close()
	guaranteed := openNumeric(t, dir, Guaranteed, 0, numericReader())
	c = acquireResource(t, guaranteed, "guaranteed", 1000, 6<<30)
	finishResource(t, c, true, true)
	guaranteed.Close()
	if shrunk, err := openNodeResources(NodeResourceConfig{StateDir: dir, MemoryPolicy: Guaranteed, MemoryPoolBytes: 4 << 30}, numericReader(), time.Millisecond); err == nil {
		shrunk.Close()
		t.Fatal("pool shrank below existing maximum promises")
	}
	restored := openNumeric(t, dir, Guaranteed, 0, numericReader())
	if s := restored.Status(); s.MemoryPoolBytes != 8<<30 || s.CommittedMemoryBytes != 6<<30 {
		t.Fatalf("rejected pool shrink changed promises: %+v", s)
	}
}

func TestStaleFramesBlockNewClaimsWithoutRevokingExistingWork(t *testing.T) {
	r := numericReader()
	n := openNumeric(t, filepath.Join(t.TempDir(), "node"), Guaranteed, 8<<30, r)
	current := acquireResource(t, n, "already-starting", 1000, 1<<30)
	r.mu.Lock()
	r.stale = true
	r.mu.Unlock()
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Reason == "CPU observation stale" })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := n.Acquire(ctx, "stale-new", "/owned/home", 1000, 1<<30); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if s := n.Status(); s.ClaimedCPU != 1000 || s.PendingMemoryBytes != 1<<30 {
		t.Fatalf("stale observation revoked existing claim: %+v", s)
	}
	finishResource(t, current, false, false)
	r.mu.Lock()
	r.stale = false
	r.mu.Unlock()
	next := acquireResource(t, n, "fresh-again", 1000, 1<<30)
	finishResource(t, next, false, false)
}

func TestAbsenceReconciliationCannotEraseAnActiveStartupClaim(t *testing.T) {
	n := openNumeric(t, filepath.Join(t.TempDir(), "node"), Guaranteed, 8<<30, numericReader())
	claim := acquireResource(t, n, "still-starting", 1000, 1<<30)
	if err := n.ConfirmAbsent("still-starting", "/owned/home"); err == nil {
		t.Fatal("reconciliation erased active startup memory commitment")
	}
	if s := n.Status(); s.CommittedMemoryBytes != 1<<30 || s.ClaimedCPU != 1000 {
		t.Fatalf("active startup ownership changed: %+v", s)
	}
	finishResource(t, claim, false, false)
	if s := n.Status(); s.CommittedMemoryBytes != 0 || s.TrackedResidents != 0 || s.ClaimedCPU != 0 {
		t.Fatalf("pre-native cancellation failed to free exact claim: %+v", s)
	}
}

func TestDefaultMemoryPolicyHoldsReadyMaximumAndUnknownRowsAcrossRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	n := openNumeric(t, dir, "", 2<<30, numericReader())
	ready := acquireResource(t, n, "ready-default", 1000, 1<<30)
	finishResource(t, ready, true, true)
	unknown := acquireResource(t, n, "unknown-default", 1000, 1<<30)
	finishResource(t, unknown, true, false)
	if _, err := n.Acquire(context.Background(), "pool-full", "/owned/home", 1000, 1<<30); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("default policy silently overcommitted resident maximum: %v", err)
	}
	n.Close()
	recovered := openNumeric(t, dir, "", 0, numericReader())
	if s := recovered.Status(); s.CommittedMemoryBytes != 2<<30 || s.TrackedResidents != 2 || s.PendingReasons["unknown-default"] != "startup-cleanup-pending" {
		t.Fatalf("restart erased unknown/default promises: %+v", s)
	}
}

func TestWeightedMemoryFIFOAndExternalHeadroomWake(t *testing.T) {
	r := numericReader()
	r.available = 10 << 30
	n := openNumeric(t, filepath.Join(t.TempDir(), "node"), Guaranteed, 8<<30, r)
	holder := acquireResource(t, n, "memory-holder", 1000, 4<<30)
	ctx, cancel := context.WithCancel(context.Background())
	head := make(chan error, 1)
	go func() { _, err := n.Acquire(ctx, "large-head", "/owned/home", 1000, 4<<30); head <- err }()
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 1 })
	tail := make(chan *StartupClaim, 1)
	go func() {
		c, err := n.Acquire(context.Background(), "small-tail", "/owned/home", 1000, 1<<30)
		if err == nil {
			tail <- c
		}
	}()
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 2 })
	select {
	case <-tail:
		t.Fatal("small RAM demand barged past weighted FIFO head")
	default:
	}
	cancel()
	if err := <-head; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	select {
	case c := <-tail:
		finishResource(t, c, false, false)
	case <-time.After(time.Second):
		t.Fatal("memory queue cancellation stranded tail")
	}
	finishResource(t, holder, false, false)
	r.mu.Lock()
	r.available = 6 << 30
	r.mu.Unlock()
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.AvailableMemoryBytes == 2<<30 && s.ClaimedCPU == 0 })
	result := make(chan *StartupClaim, 1)
	go func() {
		c, err := n.Acquire(context.Background(), "external-memory-relief", "/owned/home", 1000, 3<<30)
		if err == nil {
			result <- c
		}
	}()
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 1 })
	r.mu.Lock()
	r.available = 8 << 30
	r.mu.Unlock()
	select {
	case c := <-result:
		finishResource(t, c, false, false)
	case <-time.After(time.Second):
		t.Fatal("external memory relief did not wake waiter")
	}
	if s := n.Status(); s.PendingMemoryBytes != 0 || s.CommittedMemoryBytes != 0 || s.ClaimedCPU != 0 {
		t.Fatalf("weighted memory claims leaked: %+v", s)
	}
}

func TestOneAcceptedRunCannotEarnGuestCreditForTwoStartupClaims(t *testing.T) {
	n := openNumeric(t, filepath.Join(t.TempDir(), "node"), Guaranteed, 8<<30, numericReader())
	first := acquireResource(t, n, "first-run", 1000, 1<<30)
	second := acquireResource(t, n, "second-run", 1000, 1<<30)
	identity := RunIdentity{PID: 2, StartTicks: 123}
	if err := first.BeginNative(); err != nil {
		t.Fatal(err)
	}
	if err := second.BeginNative(); err != nil {
		t.Fatal(err)
	}
	if err := first.Register(identity, "/pinned/native"); err != nil {
		t.Fatal(err)
	}
	if err := second.Register(identity, "/pinned/native"); err == nil {
		t.Fatal("one accepted run was credited to two starting guests")
	}
	if err := first.Register(identity, "/pinned/native"); err == nil {
		t.Fatal("one claim accepted repeated registration")
	}
	finishResource(t, first, true, false)
	finishResource(t, second, true, false)
	if s := n.Status(); s.ClaimedCPU != 0 || s.CommittedMemoryBytes != 2<<30 {
		t.Fatalf("identity refusal lost unknown promises or leaked startup CPU: %+v", s)
	}
}

var authorityChildStateDir = flag.String("node-resource-lock-child-dir", "", "test-only child authority state directory")

func TestNodeAuthorityProcessLock(t *testing.T) {
	if *authorityChildStateDir != "" {
		child, err := openNodeResources(NodeResourceConfig{StateDir: *authorityChildStateDir}, numericReader(), 5*time.Millisecond)
		if err == nil {
			child.Close()
			t.Fatal("second process acquired the same node authority")
		}
		if !strings.Contains(err.Error(), "another node resource authority owns stateDir") {
			t.Fatalf("child failed for an unrelated reason: %v", err)
		}
		return
	}
	dir := filepath.Join(t.TempDir(), "node")
	openNumeric(t, dir, Guaranteed, 8<<30, numericReader())
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "-test.run=^TestNodeAuthorityProcessLock$", "-node-resource-lock-child-dir="+dir)
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	if err = command.Run(); err != nil {
		t.Fatalf("second-process authority exclusion failed: %v", err)
	}
}

func TestPersistentNodeDirectoriesDoNotAliasThroughSQLiteURICharacters(t *testing.T) {
	base := t.TempDir()
	first := openNumeric(t, filepath.Join(base, "node?pool-a#scope"), Guaranteed, 1<<30, numericReader())
	resident := acquireResource(t, first, "first-resident", 1000, 1<<30)
	finishResource(t, resident, true, true)
	second := openNumeric(t, filepath.Join(base, "node?pool-b#scope"), Guaranteed, 1<<30, numericReader())
	other := acquireResource(t, second, "other-resident", 1000, 1<<30)
	finishResource(t, other, true, true)
	first.Close()
	recovered := openNumeric(t, filepath.Join(base, "node?pool-a#scope"), Guaranteed, 0, numericReader())
	if s := recovered.Status(); s.CommittedMemoryBytes != 1<<30 || s.TrackedResidents != 1 {
		t.Fatalf("persistent node ledger URI escaped its authority directory: %+v", s)
	}
}
