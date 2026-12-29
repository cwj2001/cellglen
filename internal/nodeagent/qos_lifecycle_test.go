package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/worker"
)

func driveQoS(mibPerSec uint64) *qos.WorkloadQoS {
	return &qos.WorkloadQoS{DriveRateLimit: &qos.TokenBucketLimit{BytesPerSec: mibPerSec << 20}}
}

func setLaunchTestQoS(t *testing.T, a *Agent, limits *qos.WorkloadQoS) {
	t.Helper()
	p := runtimeRevision(a, a.streams.revision()+1)
	p.Governance = &controlstreams.GovernancePolicy{TemplateQoS: []controlstreams.TemplateQoSPolicy{
		{TemplateID: a.cfg.TemplateID, QoS: *limits},
	}}
	mustOK(t, a.applyStreamPolicy(p))
}

type qosLaunchTestEngine struct {
	*suspensionStateEngine
	native   *nativeStepEngine
	host     atomic.Uint64
	launches chan qosLaunch
}

type qosLaunch struct {
	id, method string
	effective  qos.WorkloadQoS
}

func (e *qosLaunchTestEngine) HostQoS() (qos.WorkloadQoS, error) {
	if rate := e.host.Load(); rate > 0 {
		return *driveQoS(rate), nil
	}
	return qos.WorkloadQoS{}, nil
}

func (e *qosLaunchTestEngine) recordLaunch(ctx context.Context, i core.Instance, method string) {
	e.launches <- qosLaunch{id: i.ID, method: method, effective: worker.EffectiveQoS(ctx)}
}

func (e *qosLaunchTestEngine) Provision(ctx context.Context, i core.Instance, s core.Storage) (core.LifecycleResult, error) {
	e.recordLaunch(ctx, i, "provision")
	return e.stateEngine.Provision(ctx, i, s)
}

func (e *qosLaunchTestEngine) Restore(ctx context.Context, i core.Instance, s core.Storage, snap core.Snapshot) (core.LifecycleResult, error) {
	e.recordLaunch(ctx, i, "restore")
	return e.stateEngine.Restore(ctx, i, s, snap)
}

func (e *qosLaunchTestEngine) RestoreSuspended(ctx context.Context, i core.Instance, s core.Storage, snap core.Snapshot, intent worker.SuspensionIntent) error {
	e.recordLaunch(ctx, i, "wake")
	return e.suspensionStateEngine.RestoreSuspended(ctx, i, s, snap, intent)
}

func (e *qosLaunchTestEngine) CaptureStepInPlace(ctx context.Context, i core.Instance, id string) (string, int64, error) {
	return e.native.CaptureStepInPlace(ctx, i, id)
}

func (e *qosLaunchTestEngine) RestoreStepInPlace(ctx context.Context, i core.Instance, s core.Storage, snap core.Snapshot) error {
	e.recordLaunch(ctx, i, "rewind")
	return e.native.RestoreStepInPlace(ctx, i, s, snap)
}

func requireQoSLaunch(t *testing.T, e *qosLaunchTestEngine, id, method string, rate uint64) qos.WorkloadQoS {
	t.Helper()
	var launch qosLaunch
	select {
	case launch = <-e.launches:
	case <-time.After(2 * time.Second):
		t.Fatalf("no %s launch for %s", method, id)
	}
	if launch.id != id || launch.method != method || launch.effective.DriveRateLimit == nil || launch.effective.DriveRateLimit.BytesPerSec != rate<<20 {
		t.Fatalf("launch %s/%s used %+v, want %s/%s with %d MiB/s", launch.id, launch.method, launch.effective.DriveRateLimit, id, method, rate)
	}
	return launch.effective
}

func requireRawQoS(t *testing.T, got *qos.WorkloadQoS, rate uint64) {
	t.Helper()
	if got == nil || got.DriveRateLimit == nil || got.DriveRateLimit.BytesPerSec != rate<<20 {
		t.Fatalf("caller override not retained at %d MiB/s: %+v", rate, got)
	}
}

func qosAdmissionHarness(t *testing.T) *harness {
	t.Helper()
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30, StartupCPUMilliPerVCPU: 1000,
		StartupOverflow: &worker.StartupOverflowConfig{Mode: "queue", MaxQueued: 8, MaxWaitSeconds: 10},
	}, overflowObservation{})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	h := newHarnessConfig(t, resources, 41119, 41119)
	h.cfg.Worker.OperationTimeoutSeconds = 5
	h.engine.cfg = h.cfg.Worker
	h.engine.version = "0.11.7"
	deadline := time.Now().Add(2 * time.Second)
	for !resources.Admission(resources.StartupCPUDemand(1), 64<<20).Accepting {
		if time.Now().After(deadline) {
			t.Fatal("startup frame unavailable")
		}
		time.Sleep(time.Millisecond)
	}
	return h
}

func TestQoSQueuedLaunchAndAcceptedReplayAfterTighten(t *testing.T) {
	ctx := t.Context()
	h := qosAdmissionHarness(t)
	e := &qosLaunchTestEngine{suspensionStateEngine: &suspensionStateEngine{stateEngine: h.engine}, launches: make(chan qosLaunch, 4)}
	s := startRemoteSuspensionHarness(t, h, e, false)
	a := h.agent
	setLaunchTestQoS(t, a, driveQoS(2000))
	e.host.Store(1500)

	refuse := func(q CreateRequest) {
		t.Helper()
		before := createResultChanges(t, a)
		_, err := s.Create(ctx, q)
		var refusal *Error
		if !errors.As(err, &refusal) || refusal.Code != "qos_exceeds_policy" || !NotAccepted(err) || !refusal.AuthenticatedDisposition() {
			t.Fatalf("expected proven QoS refusal, got %v", err)
		}
		if changed := createResultChanges(t, a); changed != before {
			t.Fatalf("QoS refusal wrote authority: changes %d -> %d", before, changed)
		}
	}
	widenHost := h.request()
	widenHost.QoS = driveQoS(1600)
	refuse(widenHost)

	// Hold the only native startup permit across acceptance and replay.
	permit, err := h.resources.AcquireStartupSlot(ctx, 100000)
	mustOK(t, err)
	defer permit()
	q := createIntentRequest(h)
	q.Async, q.QoS = true, driveQoS(1200)
	queued, err := s.Create(ctx, q)
	mustOK(t, err)
	if queued.State != "queued" {
		t.Fatalf("first admission bypassed the queue: %q", queued.State)
	}
	requireRawQoS(t, queued.QoS, 1200)
	lookupCreateResult(t, s, q, true, "accepted", "pending")
	key := "create:" + q.OperationID
	var rawIntent []byte
	mustOK(t, a.journal.db.QueryRow("SELECT payload FROM intents WHERE key=?", key).Scan(&rawIntent))
	intent, ok := decodeCreateIntent(rawIntent, key, q.ID, q.OperationID)
	if !ok {
		t.Fatal("accepted intent is unreadable")
	}
	requireRawQoS(t, intent.Create.QoS, 1200)

	e.host.Store(1000)
	refuse(widenHost) // no free port remains; host QoS must still beat spillover
	setLaunchTestQoS(t, a, driveQoS(800))
	widenTemplate := h.request()
	widenTemplate.QoS = driveQoS(900)
	refuse(widenTemplate)
	replay, err := s.Create(ctx, q)
	mustOK(t, err)
	if replay.ID != queued.ID || replay.State != "queued" {
		t.Fatalf("queued replay lost accepted authority: %+v", replay)
	}
	lookupCreateResult(t, s, q, true, "accepted", "pending")

	permit()
	requireQoSLaunch(t, e, q.ID, "provision", 800)
	ready := waitIdlePhase(t, a, q.ID, "ready", time.Now().Add(2*time.Second))
	requireRawQoS(t, ready.QoS, 1200)
	setLaunchTestQoS(t, a, driveQoS(400))
	replay, err = s.Create(ctx, q)
	mustOK(t, err)
	if replay.AccessToken != ready.AccessToken || replay.State != "running" {
		t.Fatal("completed replay changed the authoritative outcome")
	}
	result := lookupCreateResult(t, s, q, true, "accepted", "ready")
	requireRawQoS(t, result.Instance.QoS, 1200)
	requireRawQoS(t, q.QoS, 1200)
	changed := q
	changed.QoS = driveQoS(300)
	requireCreateResultConflict(t, s, changed)
	if _, err := s.Create(ctx, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("replay accepted changed override: %v", err)
	}
}

type qosAdmissionTestEngine struct {
	*stateEngine
	blockedRead int32
	reads       atomic.Int32
	entered     chan struct{}
	release     chan struct{}
}

func (e *qosAdmissionTestEngine) HostQoS() (qos.WorkloadQoS, error) {
	if e.reads.Add(1) == e.blockedRead {
		close(e.entered)
		<-e.release
		return qos.WorkloadQoS{}, errors.New("host policy unreadable")
	}
	return *driveQoS(1500), nil
}

func TestQoSHostAdmissionReadDoesNotHoldAgentLock(t *testing.T) {
	for _, tc := range []struct {
		name        string
		blockedRead int32
	}{
		{"before-capacity", 1},
		{"before-reservation", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := qosAdmissionHarness(t)
			e := &qosAdmissionTestEngine{stateEngine: h.engine, blockedRead: tc.blockedRead, entered: make(chan struct{}), release: make(chan struct{})}
			s := startRemoteSuspensionHarness(t, h, e, false)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			permit, err := h.resources.AcquireStartupSlot(ctx, 100000)
			mustOK(t, err)
			defer permit()
			release := sync.OnceFunc(func() { close(e.release) })
			defer release()

			q := createIntentRequest(h)
			q.Async, q.QoS = true, driveQoS(1200)
			before := createResultChanges(t, h.agent)
			type outcome struct {
				instance core.Instance
				err      error
			}
			done := make(chan outcome, 1)
			go func() {
				i, err := s.Create(ctx, q)
				done <- outcome{i, err}
			}()
			select {
			case <-e.entered:
			case <-ctx.Done():
				t.Fatal("create did not reach host policy IO")
			}

			// The pending filesystem read cannot block a lookup using Agent.mu.
			result, err := s.CreateResult(ctx, CreateResultRequest{ID: q.ID, OperationID: q.OperationID, Expected: &q})
			mustOK(t, err)
			if result.Acceptance != "unaccepted" || result.State != "not_accepted" || result.Instance != nil {
				t.Fatalf("host planning published premature acceptance: %+v", result)
			}
			if tc.blockedRead == 1 {
				release()
				got := <-done
				var refusal *Error
				if !errors.As(got.err, &refusal) || refusal.Code != "qos_policy_unavailable" || !NotAccepted(got.err) || !refusal.AuthenticatedDisposition() {
					t.Fatalf("expected proven host refusal, got %v", got.err)
				}
				if createResultChanges(t, h.agent) != before {
					t.Fatal("host policy refusal wrote authority")
				}
				q.QoS = nil
				_, err = s.Create(ctx, q)
				mustOK(t, err)
				if e.reads.Load() != 1 {
					t.Fatal("create without an override read host QoS policy")
				}
				return
			}

			// Another request can accept the same operation during final host
			// planning. That acceptance outranks a stale unavailable result.
			accepted, err := s.Create(ctx, q)
			mustOK(t, err)
			reads := e.reads.Load()
			release()
			got := <-done
			mustOK(t, got.err)
			if got.instance.ID != accepted.ID || e.reads.Load() != reads {
				t.Fatalf("racing create did not replay accepted work: %q, want %q", got.instance.ID, accepted.ID)
			}
		})
	}
}

func TestQoSLocalSnapshotWakeRewindAndStepForkAfterTighten(t *testing.T) {
	h, suspension := autoPauseHarness(t, 12000, 12004)
	h.cfg.SharedChunkCacheBytes = 1 << 20
	e := &qosLaunchTestEngine{suspensionStateEngine: suspension, native: &nativeStepEngine{stateEngine: h.engine}, launches: make(chan qosLaunch, 8)}
	ctx := t.Context()
	s := startRemoteSuspensionHarness(t, h, e, true)
	setPolicy := func(drive uint64, connections uint32) {
		limits := driveQoS(drive)
		limits.NetworkConnLimit = &egress.ConnLimit{NewConnsPerSecond: connections}
		setLaunchTestQoS(t, h.agent, limits)
	}
	setPolicy(2000, 20)
	request := h.request()
	request.QoS = driveQoS(1200)
	request.QoS.NetworkConnLimit = &egress.ConnLimit{NewConnsPerSecond: 12}
	source, err := s.Create(ctx, request)
	mustOK(t, err)
	requireQoSLaunch(t, e, source.ID, "provision", 1200)
	step := captureForkStep(t, h.agent, source)
	snapshot, err := s.Capture(ctx, source.ID, "capture-before-tighten")
	mustOK(t, err)
	var rawFork []byte
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", snapshot.ID).Scan(&rawFork))
	var captured forkDTO
	mustOK(t, json.Unmarshal(rawFork, &captured))
	requireRawQoS(t, captured.QoS, 1200)

	hibernated, err := s.(SuspensionService).Suspend(ctx, source.ID, "hibernate", "hibernate-before-tighten")
	mustOK(t, err)
	requireRawQoS(t, hibernated.QoS, 1200)
	h.stop()
	s = startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	setPolicy(800, 8)
	woken, err := s.(SuspensionService).Resume(ctx, source.ID, "wake-after-tighten")
	mustOK(t, err)
	requireQoSLaunch(t, e, source.ID, "wake", 800)
	requireRawQoS(t, woken.QoS, 1200)

	setPolicy(700, 7)
	fork, err := s.RestoreSandbox(ctx, snapshot.ID, h.request())
	mustOK(t, err)
	requireQoSLaunch(t, e, fork.ID, "restore", 700)
	requireRawQoS(t, fork.QoS, 1200)

	setPolicy(600, 6)
	id := rewindIdentity(woken)
	_, err = a.rewind.Rewind(ctx, RewindRequest{Identity: id, Step: step.Name})
	mustOK(t, err)
	rewindQoS := requireQoSLaunch(t, e, source.ID, "rewind", 600)
	if conn := rewindQoS.NetworkConnLimit; conn == nil || *conn != (egress.ConnLimit{NewConnsPerSecond: 6, NewConnsBurst: 32}) {
		t.Fatalf("rewind did not receive the tightened connection ceiling: %+v", conn)
	}
	rewound, err := s.Instance(ctx, source.ID)
	mustOK(t, err)
	requireRawQoS(t, rewound.QoS, 1200)

	setPolicy(500, 5)
	forker, done, err := a.LocalStepForker(ctx, rewound)
	mustOK(t, err)
	branches, err := forker.ForkFromStep(ctx, ForkFromStepRequest{SourceSandboxID: source.ID, StepName: step.Name, Count: 1, Concurrency: 1})
	done()
	mustOK(t, err)
	if branches.Created != 1 {
		t.Fatalf("step fork failed: %+v", branches)
	}
	child, err := s.Instance(ctx, branches.Branches[0].Identity.SandboxID)
	mustOK(t, err)
	requireQoSLaunch(t, e, child.ID, "restore", 500)
	requireRawQoS(t, child.QoS, 1200)
}
