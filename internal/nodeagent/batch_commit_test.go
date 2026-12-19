package nodeagent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/worker"
	"github.com/mattn/go-sqlite3"
)

type batchCPUs int

func (cpus batchCPUs) Observe(now time.Time) (worker.ResourceObservation, error) {
	return worker.ResourceObservation{CPUTime: now, CPUCount: int(cpus), MemoryAvailableBytes: 16 << 30, MemoryTotalBytes: 32 << 30}, nil
}

func batchHarness(t *testing.T, cpus, queued int) *harness {
	t.Helper()
	r, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 8 << 30,
		StartupOverflow: &worker.StartupOverflowConfig{Mode: "queue", MaxQueued: queued, MaxWaitSeconds: 5},
	}, batchCPUs(cpus))
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })
	return newHarnessPorts(t, r, 20000, 20127)
}

// Capture the committed main+WAL bytes before Close can checkpoint them.
// Reopening those bytes exercises crash recovery, not just a clean disconnect.
func restartBatchWAL(t *testing.T, h *harness) {
	t.Helper()
	incarnation := h.agent.Incarnation()
	writer, err := h.agent.journal.db.Conn(context.Background())
	mustOK(t, err)
	defer writer.Close()
	path := filepath.Join(h.cfg.StateDir, "agent.sqlite")
	main, err := os.ReadFile(path)
	mustOK(t, err)
	wal, err := os.ReadFile(path + "-wal")
	mustOK(t, err)
	if len(wal) <= 32 {
		t.Fatal("missing committed WAL frames")
	}
	mustOK(t, writer.Close())
	h.stop()
	mustOK(t, os.WriteFile(path, main, 0600))
	mustOK(t, os.WriteFile(path+"-wal", wal, 0600))
	h.start()
	if h.agent.Incarnation() != incarnation {
		t.Fatal("restart changed journal identity")
	}
}

func TestBatchAgentConcurrentCommitsAndCrashRecovery(t *testing.T) {
	const count = 64
	h := batchHarness(t, count, count)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var requests [count]CreateRequest
	var instances [count]core.Instance
	for i := range requests {
		requests[i] = h.request()
	}
	// Occupy the sole writer. All unrelated callers must still reach admission
	// and reserve distinct ports, not block behind a.mu or a reader on db.
	writer, err := h.agent.journal.db.Conn(ctx)
	mustOK(t, err)
	defer writer.Close()
	var wg sync.WaitGroup
	for i := range requests {
		wg.Go(func() {
			instance, err := h.agent.Create(ctx, requests[i])
			if err == nil {
				err = h.agent.BindEgressReceipt(instance.ID, i+1, domainTestReceipt(fmt.Sprintf("batch-birth-%d", i), instance.Egress.Digest))
			}
			if err != nil {
				t.Errorf("create/bind %d: %v", i, err)
			}
			instances[i] = instance
		})
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if h.agent.mu.TryLock() {
			reserved := len(h.agent.journal.admittingKeys)
			h.agent.mu.Unlock()
			if reserved == count {
				break
			}
		}
		if time.Now().After(deadline) {
			writer.Close()
			wg.Wait()
			t.Fatal("unrelated admissions blocked on the leased writer")
		}
		time.Sleep(time.Millisecond)
	}
	duplicateCtx, stop := context.WithTimeout(ctx, 20*time.Millisecond)
	_, replayErr := h.agent.Create(duplicateCtx, requests[0])
	stop()
	mustOK(t, writer.Close())
	wg.Wait()
	var cancelled *Error
	if !errors.As(replayErr, &cancelled) || cancelled.Code != "request_cancelled" {
		t.Fatalf("in-flight replay: %v", replayErr)
	}
	if t.Failed() {
		return
	}
	stats := h.agent.journal.batcher.Stats()
	if stats.Ops != count*3 || stats.MaxBatch <= 1 || stats.Batches >= stats.Ops/2 {
		t.Fatalf("admission, completion and receipt commits: %+v", stats)
	}
	restartBatchWAL(t, h)
	ports := make(map[int]bool)
	for i, before := range instances {
		after, err := h.agent.Create(ctx, requests[i])
		mustOK(t, err)
		if after.ID != before.ID || after.AccessToken != before.AccessToken || !after.ExpiresAt.Equal(before.ExpiresAt) || len(after.Ports) != 1 || after.Ports[0] != before.Ports[0] || ports[after.Ports[0].HostPort] {
			t.Fatalf("lost identity, lifetime or exclusive port %d", i)
		}
		ports[after.Ports[0].HostPort] = true
		id, digest, ok := h.agent.egressBindingForSlot(i+1, fmt.Sprintf("batch-birth-%d", i))
		if !ok || id != before.ID || digest != before.Egress.Digest {
			t.Fatalf("receipt %d did not survive recovery", i)
		}
	}
	for i := range instances {
		wg.Go(func() {
			if err := h.agent.Remove(ctx, instances[i].ID); err != nil {
				t.Errorf("remove %d: %v", i, err)
			}
		})
	}
	wg.Wait()
	if stats := h.agent.journal.batcher.Stats(); stats.Ops != 2*count || stats.MaxBatch <= 1 {
		t.Fatalf("removal commits: %+v", stats)
	}
	restartBatchWAL(t, h)
	for i, instance := range instances {
		_, phase, err := h.agent.journal.instance(instance.ID)
		if err != nil || phase != "removed" {
			t.Fatalf("removal %d: phase=%q err=%v", i, phase, err)
		}
		if _, _, ok := h.agent.egressBindingForSlot(i+1, fmt.Sprintf("batch-birth-%d", i)); ok {
			t.Fatalf("removed slot %d still active", i+1)
		}
	}
	var done, portsLeft, deadlines int
	mustOK(t, h.agent.journal.reader().QueryRow(`SELECT (SELECT count(*) FROM operations WHERE phase='done'),(SELECT count(*) FROM binding_ports),(SELECT count(*) FROM deadlines)`).Scan(&done, &portsLeft, &deadlines))
	if done != 2*count || portsLeft != 0 || deadlines != 0 || h.agent.instanceCount != 0 {
		t.Fatalf("recovery done=%d ports=%d deadlines=%d instances=%d", done, portsLeft, deadlines, h.agent.instanceCount)
	}
	h.engine.mu.Lock()
	defer h.engine.mu.Unlock()
	if h.engine.starts != count || len(h.engine.live) != 0 {
		t.Fatalf("replayed native effects: starts=%d live=%d", h.engine.starts, len(h.engine.live))
	}
}

func TestBatchCompletionSingleCommit(t *testing.T) {
	h := batchHarness(t, 4, 8)
	ctx := context.Background()
	var commits atomic.Int32
	conn, err := h.agent.journal.db.Conn(ctx)
	mustOK(t, err)
	mustOK(t, conn.Raw(func(driver any) error {
		driver.(*sqlite3.SQLiteConn).RegisterCommitHook(func() int { commits.Add(1); return 0 })
		return nil
	}))
	mustOK(t, conn.Close())
	request := h.request()
	instance, err := h.agent.Create(ctx, request)
	mustOK(t, err)
	if got := commits.Load(); got != 2 {
		t.Fatalf("%d commits, want one admission and one completion", got)
	}
	var phase, operation string
	var expires int64
	mustOK(t, h.agent.journal.reader().QueryRow(`SELECT b.phase,o.phase,d.expires FROM bindings b JOIN operations o ON o.sid=b.id JOIN deadlines d ON d.id=b.id WHERE b.id=?`, request.ID).Scan(&phase, &operation, &expires))
	if phase != "ready" || operation != "done" || expires != instance.ExpiresAt.UnixNano() {
		t.Fatalf("incomplete publication: %s %s %d", phase, operation, expires)
	}
}

func TestBatchAdmissionStatementFailureReturnsReservation(t *testing.T) {
	h := batchHarness(t, 4, 8)
	ctx := context.Background()
	r := h.request()
	_, err := h.agent.journal.db.Exec(`CREATE TRIGGER reject_before_commit BEFORE INSERT ON intents BEGIN SELECT RAISE(ABORT,'no admission'); END`)
	mustOK(t, err)
	_, err = h.agent.Create(ctx, r)
	requirePending(t, err)
	if _, _, err := h.agent.journal.instance(r.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("precommit failure retained binding: %v", err)
	}
	h.agent.mu.Lock()
	leaked := h.agent.active[r.ID] || h.agent.ambiguousAdmissions[r.ID] || h.agent.instanceCount != 0 || len(h.agent.freePorts) != h.cfg.PortMax-h.cfg.PortMin+1
	h.agent.mu.Unlock()
	if leaked {
		t.Fatal("statement failure leaked admission or became ambiguous")
	}
	_, err = h.agent.journal.db.Exec(`DROP TRIGGER reject_before_commit`)
	mustOK(t, err)
	_, err = h.agent.Create(ctx, r)
	mustOK(t, err)
}

type stampedeStage struct {
	mu           sync.Mutex
	active, peak int
	calls        map[string]int
	entered      chan struct{}
	resume       chan struct{}
}

func newStampedeStage() *stampedeStage {
	return &stampedeStage{calls: make(map[string]int), entered: make(chan struct{}, 64), resume: make(chan struct{})}
}

func (s *stampedeStage) enter(ctx context.Context, id string) error {
	s.mu.Lock()
	s.active++
	s.peak = max(s.peak, s.active)
	s.calls[id]++
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.active--; s.mu.Unlock() }()
	s.entered <- struct{}{}
	select {
	case <-s.resume:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type stampedeEngine struct {
	*stateEngine
	plan, provision *stampedeStage
}

func (e *stampedeEngine) PlanEgress(ctx context.Context, id string, req egress.Request, _ string, _ core.Storage) (egress.Captured, error) {
	if err := e.plan.enter(ctx, id); err != nil {
		return egress.Captured{}, err
	}
	return egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}, req)
}

func (e *stampedeEngine) Provision(ctx context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	if err := e.provision.enter(ctx, i.ID); err != nil {
		return core.LifecycleResult{}, err
	}
	return e.stateEngine.Provision(ctx, i, storage)
}

// Detect when execute first waits on cancellation, without a timing guess.
type commandWaitContext struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func (c *commandWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

type gatedRemovalEngine struct {
	*stateEngine
	gate *stampedeStage
}

func (e *gatedRemovalEngine) Remove(ctx context.Context, i core.Instance) error {
	if err := e.gate.enter(ctx, i.ID); err != nil {
		return err
	}
	return e.stateEngine.Remove(ctx, i)
}

func TestBatchRemoveJoinsExpiry(t *testing.T) {
	for _, fault := range []bool{false, true} {
		t.Run(map[bool]string{false: "committed", true: "completion-uncertain"}[fault], func(t *testing.T) {
			h := batchHarness(t, 2, 4)
			a := h.agent
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			gate := newStampedeStage()
			a.mu.Lock()
			a.engine = &gatedRemovalEngine{h.engine, gate}
			a.mu.Unlock()
			i, err := a.Create(ctx, h.request())
			mustOK(t, err)
			if fault {
				faultCompletion(t, h)
			}
			setWallTime(a, i.ExpiresAt)
			a.mu.Lock()
			expiry := a.expiryCommandLocked(i.ID)
			a.mu.Unlock()
			leader := make(chan error, 1)
			go func() { leader <- remoteError(a.executeExpiryTask(ctx, expiry)) }()
			select {
			case <-gate.entered:
			case err := <-leader:
				t.Fatalf("expiry did not reach native removal: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			// Do not schedule another sweep after the injected completion fault.
			a.wallNow.Store(nil)

			// The binding is already removing, not merely waiting for admission.
			wait := &commandWaitContext{Context: ctx, waiting: make(chan struct{})}
			follower := make(chan error, 1)
			go func() {
				follower <- remoteError(a.execute(wait, command{Operation: "remove", ID: i.ID, Key: "remove:" + i.ID}))
			}()
			select {
			case <-wait.waiting:
			case err := <-follower:
				t.Fatalf("explicit remove returned before expiry settled: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			var cancelled bool
			mustOK(t, a.journal.reader().QueryRow("SELECT EXISTS(SELECT 1 FROM cancellations WHERE id=?)", i.ID).Scan(&cancelled))
			if cancelled {
				t.Fatal("exact removal replay queued a cancellation")
			}
			close(gate.resume)
			if fault {
				requirePending(t, <-leader)
				requirePending(t, <-follower)
			} else {
				mustOK(t, <-leader)
				mustOK(t, <-follower)
			}
			_, phase, err := a.journal.instance(i.ID)
			mustOK(t, err)
			gate.mu.Lock()
			defer gate.mu.Unlock()
			if gate.calls[i.ID] != 1 || fault && phase != "removing" || !fault && phase != "removed" {
				t.Fatalf("native removals = %d, phase = %s", gate.calls[i.ID], phase)
			}
		})
	}
}

func TestTemplateChangeWhileWaitingForStartupSlot(t *testing.T) {
	for _, change := range []string{"manifest", "cpu", "unready", "removed"} {
		t.Run(change, func(t *testing.T) {
			h := batchHarness(t, 1, 1)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			release, err := h.resources.AcquireStartupSlot(ctx, 1000)
			mustOK(t, err)
			defer release()

			req := h.request()
			tpl, _ := h.agent.templateInfo(req.TemplateID)
			tpl.ManifestSHA256 = testTemplateDigest("original")
			req.TemplateManifestSHA256 = tpl.ManifestSHA256
			engine := &stampedeEngine{h.engine, newStampedeStage(), newStampedeStage()}
			close(engine.plan.resume)
			close(engine.provision.resume)
			h.agent.mu.Lock()
			h.agent.engine = engine
			h.agent.updateTemplateCatalogLocked(map[string]TemplateInfo{req.TemplateID: tpl})
			h.agent.mu.Unlock()

			wait := &commandWaitContext{Context: ctx, waiting: make(chan struct{})}
			result := make(chan response, 1)
			go func() {
				result <- h.agent.execute(wait, command{Operation: "create", Key: "create:" + req.ID, Create: &req})
			}()
			select {
			case <-wait.waiting:
			case <-ctx.Done():
				t.Fatal("create did not queue for a startup slot")
			}
			want := "template_unavailable"
			switch change {
			case "manifest":
				tpl.ManifestSHA256 = testTemplateDigest("replacement")
				want = "template_manifest_mismatch"
			case "cpu":
				tpl.Profile.CPUCount++
			case "unready":
				tpl.Ready = false
			case "removed":
				want = "template_manifest_mismatch"
			}
			next := make(map[string]TemplateInfo)
			if change != "removed" {
				next[req.TemplateID] = tpl
			}
			h.agent.mu.Lock()
			h.agent.updateTemplateCatalogLocked(next)
			h.agent.mu.Unlock()
			release()
			select {
			case out := <-result:
				if out.Code != want || !NotAccepted(remoteError(out)) || len(engine.plan.calls) != 0 || h.agent.journal.batcher.Stats().Ops != 0 {
					t.Fatalf("changed template reached planning or admission: %+v, want %s", out, want)
				}
			case <-ctx.Done():
				t.Fatal("create did not return after startup slot grant")
			}
			// The refused request must return the only permit.
			again, err := h.resources.AcquireStartupSlot(ctx, 1000)
			mustOK(t, err)
			again()
		})
	}
}

func TestStampedeRestoreCancellationBeforePlan(t *testing.T) {
	h := batchHarness(t, 1, 1)
	ctx := context.Background()
	source, err := h.agent.Create(ctx, h.request())
	mustOK(t, err)
	snapshot, err := h.agent.Capture(ctx, source.ID, "batch-restore-source")
	mustOK(t, err)
	engine := &stampedeEngine{h.engine, newStampedeStage(), newStampedeStage()}
	h.agent.mu.Lock()
	h.agent.engine = engine
	h.agent.mu.Unlock()
	release, err := h.resources.AcquireStartupSlot(ctx, 1000)
	mustOK(t, err)
	defer release()
	request := h.request()
	request.TemplateID = ""
	before := h.agent.journal.batcher.Stats()
	request.TemplateManifestSHA256 = testTemplateDigest("stale")
	stale, stop := context.WithTimeout(ctx, time.Second)
	_, err = h.agent.RestoreSandbox(stale, snapshot.ID, request)
	stop()
	requireTemplateCode(t, err, "template_manifest_mismatch")
	request.TemplateManifestSHA256 = ""
	wait, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	_, err = h.agent.RestoreSandbox(wait, snapshot.ID, request)
	var refused *Error
	if !errors.As(err, &refused) || refused.Code != "request_cancelled" || len(engine.plan.calls) != 0 || h.agent.journal.batcher.Stats() != before {
		t.Fatalf("queued restore reached planning or admission: %v", err)
	}
	release()
	close(engine.plan.resume)
	restored, err := h.agent.RestoreSandbox(ctx, snapshot.ID, request)
	mustOK(t, err)
	if restored.TemplateID != source.TemplateID || engine.plan.calls[request.ID] != 1 {
		t.Fatal("restore did not use the source template after release")
	}
}

func TestStampedeBoundBeforePlanAndAdmission(t *testing.T) {
	const count, limit, queued = 64, 4, 8
	h := batchHarness(t, limit, queued)
	engine := &stampedeEngine{h.engine, newStampedeStage(), newStampedeStage()}
	h.agent.mu.Lock()
	h.agent.engine = engine
	h.agent.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	type result struct {
		id  string
		err error
	}
	results := make(chan result, count)
	for range count {
		q := h.request()
		go func() { _, err := h.agent.Create(ctx, q); results <- result{q.ID, err} }()
	}
	waitStage := func(s *stampedeStage) {
		t.Helper()
		for range limit {
			select {
			case <-s.entered:
			case <-ctx.Done():
				t.Fatal("pipeline never filled")
			}
		}
	}
	waitStage(engine.plan)
	var refusedIDs []string
	for range count - limit - queued {
		select {
		case r := <-results:
			var e *Error
			if !errors.As(r.err, &e) || e.Code != "node_capacity" || e.Pending || e.Started {
				t.Fatalf("overflow %s: %v", r.id, r.err)
			}
			refusedIDs = append(refusedIDs, r.id)
		case <-ctx.Done():
			t.Fatal("overflow waited for a startup slot")
		}
	}
	if stats := h.agent.journal.batcher.Stats(); stats.Ops != 0 {
		t.Fatalf("admission before planning: %+v", stats)
	}
	close(engine.plan.resume)
	waitStage(engine.provision)
	close(engine.provision.resume)
	for range limit + queued {
		select {
		case r := <-results:
			mustOK(t, r.err)
		case <-ctx.Done():
			t.Fatal("accepted burst did not drain")
		}
	}
	for _, stage := range []*stampedeStage{engine.plan, engine.provision} {
		if stage.peak != limit || stage.active != 0 || len(stage.calls) != limit+queued {
			t.Fatalf("peak=%d active=%d calls=%d", stage.peak, stage.active, len(stage.calls))
		}
		for _, id := range refusedIDs {
			if stage.calls[id] != 0 {
				t.Fatalf("rejected %s reached engine", id)
			}
		}
	}
	for _, id := range refusedIDs {
		var rows int
		mustOK(t, h.agent.journal.reader().QueryRow(`SELECT (SELECT count(*) FROM operations WHERE sid=?)+(SELECT count(*) FROM bindings WHERE id=?)+(SELECT count(*) FROM intents WHERE key=?)`, id, id, "create:"+id).Scan(&rows))
		if rows != 0 {
			t.Fatalf("rejected %s wrote %d admission rows", id, rows)
		}
	}
}
