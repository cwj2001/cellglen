package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http/httptest"
	"regexp"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestMaxUnavailableGuardrail(t *testing.T) {
	const exceeded, invalid = ErrClusterDisruptionBudgetExceeded, ErrInvalidDrainConfig
	for _, tc := range []struct {
		name                               string
		total, draining, newly, pct, count int
		want                               error
	}{
		{"single node", 1, 0, 1, 100, 1, exceeded},
		{"last healthy at 100 percent", 5, 4, 1, 100, 0, exceeded},
		{"last healthy with high count", 5, 3, 2, 0, 99, exceeded},
		{"more than total", 5, 2, 4, 100, 99, exceeded},
		{"already all draining", 3, 3, 0, 100, 3, exceeded},
		{"one healthy left", 5, 3, 1, 100, 99, nil},
		{"floor to zero", 3, 0, 1, 25, 0, exceeded},
		{"floor to one", 3, 0, 1, 34, 0, nil},
		{"floor not ceiling", 3, 1, 1, 34, 0, exceeded},
		{"exact percentage", 5, 1, 1, 40, 0, nil},
		{"over percentage", 5, 1, 2, 40, 0, exceeded},
		{"count only", 8, 1, 2, 0, 3, nil},
		{"over count", 8, 2, 2, 0, 3, exceeded},
		{"both at limit", 8, 1, 1, 25, 2, nil},
		{"count stricter", 8, 1, 2, 50, 2, exceeded},
		{"percentage stricter", 8, 1, 2, 25, 4, exceeded},
		{"count cannot override floor", 3, 0, 1, 25, 2, exceeded},
		{"zero budget", 8, 0, 1, 0, 0, exceeded},
		{"no disruptions", 1, 0, 0, 0, 0, nil},
		{"no new drains", 8, 2, 0, 25, 0, nil},
		{"already over budget", 8, 3, 0, 25, 0, exceeded},
		{"empty cluster", 0, 0, 0, 100, 9, exceeded},
		{"negative total", -1, 0, 0, 0, 0, invalid},
		{"negative draining", 4, -1, 1, 0, 0, invalid},
		{"negative new", 4, 0, -1, 0, 0, invalid},
		{"negative percentage", 4, 0, 1, -1, 0, invalid},
		{"percentage over 100", 4, 0, 1, 101, 0, invalid},
		{"negative count", 4, 0, 1, 0, -1, invalid},
		{"inconsistent draining", 4, 5, 0, 0, 0, invalid},
		{"draining on empty cluster", 0, 1, 0, 0, 0, invalid},
		{"large request", math.MaxInt, 1, math.MaxInt, 100, 0, exceeded},
		{"large percentage at floor", math.MaxInt, 0, math.MaxInt / 2, 50, 0, nil},
		{"large percentage over floor", math.MaxInt, 0, math.MaxInt/2 + 1, 50, 0, exceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckMaxUnavailable(tc.total, tc.draining, tc.newly, tc.pct, tc.count)
			if !errors.Is(err, tc.want) || (err != nil && errors.Unwrap(err) == nil) {
				t.Fatalf("CheckMaxUnavailable: got %v, want %v", err, tc.want)
			}
		})
	}
}

type drainTestBackend func(context.Context, string, string, DrainAction) error

func (f drainTestBackend) HibernateRemote(ctx context.Context, nodeID, sandboxID string) error {
	return f(ctx, nodeID, sandboxID, DrainActionHibernateRemote)
}

func (f drainTestBackend) Terminate(ctx context.Context, nodeID, sandboxID string) error {
	return f(ctx, nodeID, sandboxID, DrainActionTerminate)
}

func newTestDrainEvictor(t *testing.T, cfg NodeDrainEvictorConfig) *NodeDrainEvictor {
	t.Helper()
	e, err := NewNodeDrainEvictor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func drainTestSandboxes(n int) []DrainSandbox {
	sandboxes := make([]DrainSandbox, n)
	for i := range sandboxes {
		sandboxes[i] = DrainSandbox{SandboxID: fmt.Sprintf("sb-%d", i), State: "running", Pausable: i%2 == 0}
	}
	return sandboxes
}

func TestNodeDrainEvictorBoundedConcurrency(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit int
		want  int32
	}{{"default", 0, 4}, {"custom", 2, 2}, {"negative defaults", -1, 4}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				hold := make(chan struct{})
				var active, peak atomic.Int32
				backend := drainTestBackend(func(ctx context.Context, _, _ string, _ DrainAction) error {
					n := active.Add(1)
					defer active.Add(-1)
					for prev := peak.Load(); n > prev; prev = peak.Load() {
						if peak.CompareAndSwap(prev, n) {
							break
						}
					}
					if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) != 30*time.Second {
						t.Errorf("unexpected default deadline: %v", deadline)
					}
					<-hold
					return ctx.Err()
				})
				e := newTestDrainEvictor(t, NodeDrainEvictorConfig{Backend: backend, MaxConcurrent: tc.limit})
				done := make(chan struct{})
				go func() {
					defer close(done)
					report, err := e.Evict(t.Context(), "node", drainTestSandboxes(16))
					if err != nil || report != (DrainEvictionReport{Hibernated: 8, Terminated: 8}) {
						t.Errorf("report=%+v err=%v", report, err)
					}
				}()
				synctest.Wait()
				held := active.Load()
				close(hold)
				<-done
				if held != tc.want || peak.Load() != tc.want || active.Load() != 0 {
					t.Fatalf("held=%d peak=%d active=%d, want limit %d", held, peak.Load(), active.Load(), tc.want)
				}
			})
		})
	}
}

func TestNodeDrainEvictorMixedActionsAndProgress(t *testing.T) {
	hibernateErr, terminateErr := errors.New("upload failed"), errors.New("remove failed")
	sandboxes := []DrainSandbox{
		{SandboxID: "remote", State: "remote-hibernated", Pausable: true},
		{SandboxID: "run", State: "running", Pausable: true},
		{SandboxID: "remove", State: "running"},
		{SandboxID: "paused", State: "paused", Pausable: true},
		{SandboxID: "local", State: "hibernated", Pausable: true},
		{SandboxID: "terminated", State: "terminated"},
		{SandboxID: "stopped", State: "stopped"},
		{SandboxID: "deleted", State: "deleted"},
		{SandboxID: "excluded", State: "running", Pausable: true, Skip: true},
		{SandboxID: "gone", State: "running", Pausable: true},
		{SandboxID: "not-found", State: "running"},
		{SandboxID: "upload-failed", State: "running", Pausable: true},
		{SandboxID: "remove-failed", State: "running"},
		{SandboxID: ""}, {SandboxID: " \t"},
	}
	sandboxes = append(sandboxes, sandboxes[0], sandboxes[1], sandboxes[2])
	calls := map[string]struct {
		action DrainAction
		err    error
	}{
		"run":           {DrainActionHibernateRemote, nil},
		"remove":        {DrainActionTerminate, nil},
		"paused":        {DrainActionHibernateRemote, nil},
		"local":         {DrainActionHibernateRemote, nil},
		"gone":          {DrainActionHibernateRemote, fmt.Errorf("suspend: %w", ErrDrainSandboxGone)},
		"not-found":     {DrainActionTerminate, fmt.Errorf("remove: %w", nodeagent.ErrNotFound)},
		"upload-failed": {DrainActionHibernateRemote, hibernateErr},
		"remove-failed": {DrainActionTerminate, terminateErr},
	}
	var invoked atomic.Int32
	backend := drainTestBackend(func(_ context.Context, node, id string, action DrainAction) error {
		invoked.Add(1)
		want, ok := calls[id]
		if !ok || node != "node" || action != want.action {
			t.Errorf("unexpected backend call: %s %s %q", node, action, id)
		}
		return want.err
	})
	// Neither slice has a lock: both observers must see the same serialized stream.
	var configured, events []DrainProgressEvent
	e := newTestDrainEvictor(t, NodeDrainEvictorConfig{
		Backend:    backend,
		OnProgress: func(ev DrainProgressEvent) { configured = append(configured, ev) },
	})
	report, err := e.EvictWithProgress(t.Context(), "node", sandboxes, func(ev DrainProgressEvent) { events = append(events, ev) })
	if !errors.Is(err, hibernateErr) || !errors.Is(err, terminateErr) || !errors.Is(err, ErrInvalidDrainConfig) ||
		errors.Is(err, ErrDrainSandboxGone) || errors.Is(err, nodeagent.ErrNotFound) {
		t.Fatalf("joined failures: %v", err)
	}
	want := DrainEvictionReport{Hibernated: 3, Terminated: 1, Skipped: 7, Failed: 4, Remaining: 3}
	if report != want || int(invoked.Load()) != len(calls) || len(events) != 15 || !slices.Equal(configured, events) {
		t.Fatalf("report=%+v calls=%d configured=%+v events=%+v", report, invoked.Load(), configured, events)
	}
	running := DrainEvictionReport{Remaining: 9}
	seen := make(map[string]bool)
	for _, ev := range events {
		id := ev.SandboxID
		if seen[id] || ev.NodeID != "node" || ev.Duration < 0 {
			t.Fatalf("duplicate or invalid event: %+v", ev)
		}
		seen[id] = true
		action, stepErr := calls[id].action, calls[id].err
		switch id {
		case "remote", "terminated", "stopped", "deleted", "excluded":
			action = DrainActionSkip
			running.Skipped++
		case "gone", "not-found":
			action, stepErr = DrainActionSkip, nil
			running.Skipped++
			running.Remaining--
		case "", " \t":
			action, stepErr = DrainActionSkip, ErrInvalidDrainConfig
			running.Failed++
		case "upload-failed", "remove-failed":
			running.Failed++
		case "run", "paused", "local":
			running.Hibernated++
			running.Remaining--
		case "remove":
			running.Terminated++
			running.Remaining--
		default:
			t.Fatalf("unexpected sandbox: %q", id)
		}
		if ev.Report != running || ev.Action != action || !errors.Is(ev.Err, stepErr) {
			t.Fatalf("event=%+v, want action=%s err=%v report=%+v", ev, action, stepErr, running)
		}
	}
}

func TestNodeDrainEvictorSkipNonPausable(t *testing.T) {
	backend := drainTestBackend(func(_ context.Context, _, id string, action DrainAction) error {
		if id != "movable" || action != DrainActionHibernateRemote {
			t.Errorf("unexpected %s for %s", action, id)
		}
		return nil
	})
	var events []DrainProgressEvent
	e := newTestDrainEvictor(t, NodeDrainEvictorConfig{
		Backend: backend, SkipNonPausable: true,
		OnProgress: func(ev DrainProgressEvent) { events = append(events, ev) },
	})
	report, err := e.Evict(t.Context(), "node", []DrainSandbox{
		{SandboxID: "resident", State: "running"},
		{SandboxID: "movable", State: "running", Pausable: true},
	})
	if err != nil || report != (DrainEvictionReport{Hibernated: 1, Skipped: 1, Remaining: 1}) {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	if len(events) != 2 || events[0].SandboxID != "resident" || events[0].Action != DrainActionSkip || events[0].Err != nil ||
		events[0].Report != (DrainEvictionReport{Skipped: 1, Remaining: 2}) || events[1].Report != report {
		t.Fatalf("progress=%+v", events)
	}
}

func TestNodeDrainEvictorGracePeriodTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const grace = 2 * time.Second
		backend := drainTestBackend(func(ctx context.Context, _, id string, _ DrainAction) error {
			if id == "slow" {
				<-ctx.Done()
			}
			return ctx.Err()
		})
		var events []DrainProgressEvent
		e := newTestDrainEvictor(t, NodeDrainEvictorConfig{
			Backend: backend, MaxConcurrent: 1, GracePeriod: grace,
			OnProgress: func(ev DrainProgressEvent) { events = append(events, ev) },
		})
		ctx := t.Context()
		report, err := e.Evict(ctx, "node", []DrainSandbox{
			{SandboxID: "first", State: "running", Pausable: true},
			{SandboxID: "slow", State: "running", Pausable: true},
			{SandboxID: "last", State: "running", Pausable: true},
		})
		if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || report != (DrainEvictionReport{Hibernated: 2, Failed: 1, Remaining: 1}) {
			t.Fatalf("report=%+v err=%v parent=%v", report, err, ctx.Err())
		}
		if len(events) != 3 || events[1].SandboxID != "slow" || !errors.Is(events[1].Err, context.DeadlineExceeded) ||
			events[1].Duration != grace || events[1].Report != (DrainEvictionReport{Hibernated: 1, Failed: 1, Remaining: 2}) {
			t.Fatalf("progress=%+v", events)
		}
	})
}

func TestNodeDrainEvictorContextCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var started, active atomic.Int32
		backend := drainTestBackend(func(ctx context.Context, _, id string, _ DrainAction) error {
			started.Add(1)
			active.Add(1)
			defer active.Add(-1)
			if id != "sb-0" && id != "sb-1" && id != "sb-2" {
				t.Errorf("queued sandbox %s started", id)
			}
			<-ctx.Done()
			return fmt.Errorf("backend: %w", ctx.Err())
		})
		e := newTestDrainEvictor(t, NodeDrainEvictorConfig{Backend: backend, MaxConcurrent: 3})
		var report DrainEvictionReport
		var err error
		done := make(chan struct{})
		go func() {
			report, err = e.Evict(ctx, "node", drainTestSandboxes(13))
			close(done)
		}()
		synctest.Wait()
		inFlight := active.Load()
		start := time.Now()
		cancel()
		<-done
		if inFlight != 3 || started.Load() != 3 || active.Load() != 0 || time.Since(start) != 0 {
			t.Fatalf("in-flight=%d started=%d active=%d elapsed=%v", inFlight, started.Load(), active.Load(), time.Since(start))
		}
		if !errors.Is(err, context.Canceled) || report != (DrainEvictionReport{Remaining: 13}) {
			t.Fatalf("report=%+v err=%v", report, err)
		}
	})
}

type drainTestAgent struct {
	nodeagent.Service
	nodeagent.SuspensionService
	owner       core.ExecutionOwner
	suspensions [][3]string
	removals    []string
}

func (a *drainTestAgent) Suspend(_ context.Context, id, level, operationID string) (core.Instance, error) {
	a.suspensions = append(a.suspensions, [3]string{id, level, operationID})
	inst := core.Instance{ID: id, State: "remote-hibernated", Owner: a.owner}
	switch id {
	case "missing":
		return core.Instance{}, fmt.Errorf("suspend: %w", nodeagent.ErrNotFound)
	case "stale":
		inst.Owner.Incarnation = "old"
	case "local":
		inst.State = "hibernated"
	}
	return inst, nil
}

func (a *drainTestAgent) Remove(_ context.Context, id string) error {
	a.removals = append(a.removals, id)
	if id == "removed" {
		return fmt.Errorf("remove: %w", nodeagent.ErrNotFound)
	}
	return nil
}

func TestNodeDrainPeerReadyStopsQueuedEvictions(t *testing.T) {
	cfg, engine := newJournalHTTPNode(t, "test", 5)
	cfg.MaxInstances, cfg.PortMin, cfg.PortMax = 3, 42000, 42002
	f := newJournalHTTPFixture(t, cfg, engine, true, httptest.NewServer)
	n := f.app.router.nodes()[0]
	ctx := t.Context()
	var work []DrainSandbox
	for range 3 {
		i, err := n.service.Create(ctx, nodeagent.CreateRequest{TemplateID: "test", StorageMode: "none", TimeoutSeconds: 60})
		if err != nil {
			t.Fatal(err)
		}
		work = append(work, DrainSandbox{SandboxID: i.ID, State: "running"})
	}
	policy := nodeagent.NodePolicy{Version: 2, Draining: true, MaxInstances: 3, MaxSnapshots: cfg.MaxSnapshots}
	if err := n.service.ApplyPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	// The draining controller still sees the old ACK after a peer uncordons.
	e := newTestDrainEvictor(t, NodeDrainEvictorConfig{
		MaxConcurrent: 1,
		Backend: NodeAgentDrainBackend{ResolveNode: func(string) (nodeagent.Service, core.ExecutionOwner, error) {
			return n.service, n.info.Owner, nil
		}},
		OnProgress: func(ev DrainProgressEvent) {
			if ev.SandboxID == work[0].SandboxID {
				policy.Version, policy.Draining = 3, false
				if err := n.service.ApplyPolicy(ctx, policy); err != nil {
					t.Error(err)
				}
			}
		},
	})
	report, err := e.Evict(nodeagent.WithDrainPolicyVersion(ctx, 2), cfg.ID, work)
	var conflict *nodeagent.Error
	if !errors.As(err, &conflict) || conflict.Code != "policy_version_conflict" || report != (DrainEvictionReport{Terminated: 1, Failed: 1, Remaining: 2}) {
		t.Fatalf("peer uncordon: report=%+v err=%v", report, err)
	}
	for _, sb := range work[1:] {
		if i, err := n.service.Instance(ctx, sb.SandboxID); err != nil || i.State != "running" {
			t.Fatalf("evicted after ready: state=%s err=%v", i.State, err)
		}
	}
}

func TestNodeDrainEvictorGuardrailsAndNodeAgentAdapter(t *testing.T) {
	ctx := nodeagent.WithDrainPolicyVersion(t.Context(), 1)
	agent := &drainTestAgent{owner: core.ExecutionOwner{NodeID: "node", Incarnation: "boot", Generation: 1}}
	backend := NodeAgentDrainBackend{ResolveNode: func(node string) (nodeagent.Service, core.ExecutionOwner, error) {
		if node != "node" {
			t.Errorf("resolved wrong node: %q", node)
		}
		return agent, agent.owner, nil
	}}
	for _, cfg := range []NodeDrainEvictorConfig{{}, {Backend: backend, GracePeriod: -time.Second}} {
		if _, err := NewNodeDrainEvictor(cfg); !errors.Is(err, ErrInvalidDrainConfig) {
			t.Fatalf("invalid config accepted: %v", err)
		}
	}
	var draining bool
	var checkErr error
	var checks int
	e := newTestDrainEvictor(t, NodeDrainEvictorConfig{
		Backend: backend, MaxConcurrent: 1,
		IsNodeDraining: func(_ context.Context, node string) (bool, error) {
			checks++
			if node != "node" {
				t.Errorf("checked wrong node: %q", node)
			}
			return draining, checkErr
		},
	})
	sandboxes := []DrainSandbox{
		{SandboxID: "save", State: "running", Pausable: true},
		{SandboxID: "remove", State: "running"},
		{SandboxID: "missing", State: "running", Pausable: true},
		{SandboxID: "removed", State: "running"},
	}
	if _, err := e.Evict(ctx, " \t", sandboxes); !errors.Is(err, ErrInvalidDrainConfig) {
		t.Fatalf("blank node: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if report, err := e.Evict(canceled, "node", sandboxes); !errors.Is(err, context.Canceled) || report.Remaining != 4 {
		t.Fatalf("pre-canceled drain: report=%+v err=%v", report, err)
	}
	if _, err := e.Evict(ctx, "node", sandboxes); !errors.Is(err, ErrNodeNotDraining) {
		t.Fatalf("ready node: %v", err)
	}
	checkErr = errors.New("node status unavailable")
	if _, err := e.Evict(ctx, "node", sandboxes); !errors.Is(err, checkErr) {
		t.Fatalf("drain check failure: %v", err)
	}
	if checks != 2 || len(agent.suspensions) != 0 || len(agent.removals) != 0 {
		t.Fatalf("guard bypassed: checks=%d suspensions=%v removals=%v", checks, agent.suspensions, agent.removals)
	}
	draining, checkErr = true, nil
	report, err := e.Evict(ctx, "node", sandboxes)
	if err != nil || report != (DrainEvictionReport{Hibernated: 1, Terminated: 1, Skipped: 2}) {
		t.Fatalf("agent drain: report=%+v err=%v", report, err)
	}
	if !slices.Equal(agent.removals, []string{"remove", "removed"}) || len(agent.suspensions) != 2 {
		t.Fatalf("suspensions=%v removals=%v", agent.suspensions, agent.removals)
	}
	validID := regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	for i, id := range []string{"save", "missing"} {
		call := agent.suspensions[i]
		if call[0] != id || call[1] != "remote" || !validID.MatchString(call[2]) {
			t.Fatalf("Suspend arguments: %v", call)
		}
	}
	backend.NewOperationID = func(node, id string) string { return node + "-" + id }
	if err := backend.HibernateRemote(ctx, "node", "missing"); !errors.Is(err, ErrDrainSandboxGone) || agent.suspensions[2][2] != "node-missing" {
		t.Fatalf("missing suspend: err=%v calls=%v", err, agent.suspensions)
	}
	if err := backend.Terminate(ctx, "node", "removed"); !errors.Is(err, ErrDrainSandboxGone) {
		t.Fatalf("missing remove: %v", err)
	}
	for _, id := range []string{"local", "stale"} {
		if err := backend.HibernateRemote(ctx, "node", id); err == nil {
			t.Fatalf("accepted incomplete remote suspension for %q", id)
		}
	}
	backend.ResolveNode = func(string) (nodeagent.Service, core.ExecutionOwner, error) {
		return struct{ nodeagent.Service }{agent}, agent.owner, nil
	}
	if err := backend.HibernateRemote(ctx, "node", "save"); !errors.Is(err, nodeagent.ErrConflict) {
		t.Fatalf("unsupported suspension: %v", err)
	}
	resolveErr := errors.New("node unavailable")
	backend.ResolveNode = func(string) (nodeagent.Service, core.ExecutionOwner, error) {
		return nil, core.ExecutionOwner{}, resolveErr
	}
	for _, op := range []func(context.Context, string, string) error{backend.HibernateRemote, backend.Terminate} {
		if err := op(ctx, "node", "save"); !errors.Is(err, resolveErr) {
			t.Fatalf("resolve failure: %v", err)
		}
	}
}
