package nodeagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

// The agent exercises the real queues, sampler, ledger and journal. Use this
// test process only for the read-only registered birth check; the simulated
// native inventory is an in-memory map and never signals a process.
type standbyTestEngine struct {
	*catalogStateEngine
	resources    *worker.NodeResources
	prepared     chan *worker.Standby
	retired      chan string
	claimed      chan string
	cold         atomic.Int32
	claimErr     error
	afterPrepare func(context.Context)
	onRetire     func(context.Context) error
	reclaim      func(context.Context) bool
}

func (e *standbyTestEngine) SetStandbySlotReclaimer(reclaim func(context.Context) bool) {
	e.reclaim = reclaim
}

func (e *standbyTestEngine) StandbyTemplate(id, identity string) (worker.TemplateMetadata, bool) {
	m := e.catalog[0]
	return m, m.ID == id && m.ManifestSHA256 == identity
}

func (e *standbyTestEngine) AirGappedEligible(i core.Instance) bool {
	return len(i.Ports) == 1 && i.Ports[0].GuestPort == core.EnvdPort
}

func (e *standbyTestEngine) PrepareStandby(ctx context.Context, native, id, identity string) (*worker.Standby, error) {
	m := e.catalog[0].Manifest
	g := worker.StandbyGeometry{VCPUs: m.VCPUs, MemoryBytes: int64(m.MemMiB) << 20}
	run, alive, err := firecracker.ProcessIdentity(os.Getpid())
	if err != nil || !alive {
		return nil, errors.New("missing test process birth")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	birth := worker.RunIdentity{PID: uint32(run.PID), StartTicks: run.StartTicks, UID: uint32(os.Getuid())}
	claim, err := e.resources.AcquireStandby(ctx, native, e.cfg.Home, g)
	if err != nil {
		return nil, err
	}
	if err = claim.BeginNative(); err == nil {
		err = claim.Register(birth, exe)
	}
	if err = errors.Join(err, claim.Finish(err == nil, err == nil)); err != nil {
		return nil, err
	}
	vm := &worker.Standby{NativeID: native, TemplateID: id, TemplateIdentity: identity, Geometry: g, Birth: birth, Slot: 1}
	e.mu.Lock()
	e.live[native] = core.Instance{ID: native}
	e.mu.Unlock()
	e.prepared <- vm
	if e.afterPrepare != nil {
		e.afterPrepare(ctx)
	}
	return vm, nil
}

func (e *standbyTestEngine) consume(vm *worker.Standby) error {
	e.mu.Lock()
	_, present := e.live[vm.NativeID]
	delete(e.live, vm.NativeID)
	e.mu.Unlock()
	if !present {
		return errors.New("consumed a birth twice")
	}
	return e.resources.ConfirmAbsent(vm.NativeID, e.cfg.Home)
}

func (e *standbyTestEngine) RetireStandby(ctx context.Context, vm *worker.Standby) error {
	if e.onRetire != nil {
		if err := e.onRetire(ctx); err != nil {
			return err
		}
	}
	if err := e.consume(vm); err != nil {
		return err
	}
	e.retired <- vm.NativeID
	return nil
}

func (e *standbyTestEngine) ProvisionStandby(ctx context.Context, i core.Instance, s core.Storage, vm *worker.Standby) (core.LifecycleResult, error) {
	e.claimed <- vm.NativeID
	if err := e.consume(vm); err != nil {
		return core.LifecycleResult{}, err
	}
	if e.claimErr != nil {
		return core.LifecycleResult{}, e.claimErr
	}
	return e.stateEngine.Provision(ctx, i, s)
}

func (e *standbyTestEngine) Provision(ctx context.Context, i core.Instance, s core.Storage) (core.LifecycleResult, error) {
	e.cold.Add(1)
	return e.stateEngine.Provision(ctx, i, s)
}

func standbyHarness(t *testing.T) (*harness, *standbyTestEngine, *staticDiskObservationSource) {
	t.Helper()
	source := &staticDiskObservationSource{obs: worker.ResourceObservation{CPUCount: 4, MemoryAvailableBytes: 12 << 30, MemoryTotalBytes: 16 << 30}}
	cfg := worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 64 << 20, MemoryPolicy: worker.Guaranteed}
	r, err := worker.NewNodeResourcesWithObservationSource(cfg, source)
	mustOK(t, err)
	t.Cleanup(func() { mustOK(t, r.Close()) })
	h := newHarnessConfig(t, r, 32000, 32010)
	h.cfg.NodeResources = cfg
	for _, name := range []string{"networks", "snapshots", "vms"} {
		mustOK(t, os.Mkdir(filepath.Join(h.cfg.Worker.Home, name), 0700))
	}
	id := h.cfg.TemplateID
	h.cfg.StandbyPool = &StandbyPoolConfig{Enabled: true, MaxTotalStandbys: 1, MaxMemoryBytes: cfg.MemoryPoolBytes,
		IdleTTLSeconds: 30, Templates: []StandbyTemplateConfig{{TemplateID: id, TargetCount: 1}}}
	m := worker.TemplateMetadata{ID: id, ManifestSHA256: testTemplateDigest(id),
		Profile:  imagespec.Profile{CPUCount: 1, MemoryMB: 64, DiskSizeMB: 256},
		Manifest: fctemplate.Manifest{Vsock: true, VCPUs: 1, MemMiB: 64, DiskSizeMB: 256}}
	e := &standbyTestEngine{catalogStateEngine: &catalogStateEngine{stateEngine: h.engine, catalog: []worker.TemplateMetadata{m}},
		resources: r, prepared: make(chan *worker.Standby, 4), retired: make(chan string, 4), claimed: make(chan string, 4)}
	waitBalloonCapacity(t, &Agent{resources: r})
	return h, e, source
}

func openStandby(t *testing.T, h *harness, e *standbyTestEngine) *worker.Standby {
	t.Helper()
	service, err := NewLocal(h.cfg, e, h.resources)
	mustOK(t, err)
	h.agent = service.(*Agent)
	var vm *worker.Standby
	select {
	case vm = <-e.prepared:
	case <-time.After(4 * time.Second):
		t.Fatalf("no prepared standby: %+v", h.resources.Status())
	}
	p := h.agent.standbyPool
	p.mu.Lock()
	done := p.fillDone
	p.mu.Unlock()
	if done != nil {
		<-done
	}
	if !p.anonymous(vm.NativeID) || !strings.HasPrefix(vm.NativeID, "sb-") || len(vm.NativeID) != 35 {
		t.Fatalf("missing native custody: %v", vm)
	}
	return vm
}

func TestStandbyEligibility(t *testing.T) {
	h, e, _ := standbyHarness(t)
	p := newStandbyPool(&Agent{cfg: h.cfg, resources: h.resources}, e)
	m := e.catalog[0]
	i := core.Instance{ID: "create", StorageMode: "none", TemplateID: m.ID, CPUCount: 1, MemoryMB: 64, DiskSizeMB: 256,
		Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}}
	if !p.eligible(t.Context(), i, &CreateRequest{}, m.ManifestSHA256) {
		t.Fatal("rejected exact geometry and pinned generation")
	}
	for _, tc := range []struct {
		name   string
		change func(*core.Instance, *CreateRequest)
	}{
		{"cpu", func(i *core.Instance, _ *CreateRequest) { i.CPUCount++ }},
		{"memory", func(i *core.Instance, _ *CreateRequest) { i.MemoryMB++ }},
		{"disk", func(i *core.Instance, _ *CreateRequest) { i.DiskSizeMB++ }},
		{"template", func(i *core.Instance, _ *CreateRequest) { i.TemplateID = "unknown" }},
		{"storage", func(i *core.Instance, _ *CreateRequest) { i.StorageMode = "s3" }},
		{"network", func(i *core.Instance, _ *CreateRequest) { i.Ports = append(i.Ports, core.PortMapping{GuestPort: 80}) }},
		{"volume", func(_ *core.Instance, r *CreateRequest) { r.Volumes = []VolumeAttachmentRequest{{}} }},
		{"shared", func(_ *core.Instance, r *CreateRequest) { r.SharedDirs = []firecracker.SharedDirMountSpec{{}} }},
		{"deterministic", func(_ *core.Instance, r *CreateRequest) { r.Deterministic = &DeterministicRolloutSpec{} }},
	} {
		changed, req := i, CreateRequest{}
		tc.change(&changed, &req)
		if p.eligible(t.Context(), changed, &req, m.ManifestSHA256) {
			t.Errorf("eligible after changing %s", tc.name)
		}
	}
	limited := worker.WithEffectiveQoS(t.Context(), qos.WorkloadQoS{NetworkConnLimit: &egress.ConnLimit{MaxConcurrentConns: 1}})
	if p.eligible(limited, i, &CreateRequest{}, m.ManifestSHA256) || p.eligible(t.Context(), i, &CreateRequest{}, testTemplateDigest("other")) {
		t.Fatal("accepted effective connection limit or another generation")
	}
}

func TestStandbyAdmittedCreateConsumption(t *testing.T) {
	for _, tc := range []struct {
		name    string
		async   bool
		failure error
		cold    int32
		stage   string
	}{
		{"sync", false, nil, 0, "claimed"},
		{"async", true, nil, 0, "claimed"},
		{"pre-transfer", false, worker.ErrStandbyNotTransferred, 1, "transfer"},
		{"rejection-proof", false, worker.ErrStandbyRejected, 1, "rejected"},
		{"response-lost", false, disposition{}, 0, "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, e, _ := standbyHarness(t)
			e.claimErr = tc.failure
			vm := openStandby(t, h, e)
			q := h.request()
			q.StorageMode, q.StorageBindingID, q.Async = "none", "", tc.async
			trace := phasetrace.NewRecorder("launch", 64)
			i, err := h.agent.Create(phasetrace.WithRecorder(t.Context(), trace), q)
			if tc.stage == "failed" {
				requirePending(t, err)
			} else {
				mustOK(t, err)
				ready := waitIdlePhase(t, h.agent, i.ID, "ready", time.Now().Add(3*time.Second))
				if ready.State != "running" || ready.ID != q.ID {
					t.Fatalf("ready binding did not publish the running execution: %q %q", ready.ID, ready.State)
				}
			}
			select {
			case id := <-e.claimed:
				if id != vm.NativeID {
					t.Fatal("claimed the wrong birth")
				}
			default:
				t.Fatal("did not use the admitted generation")
			}
			if e.cold.Load() != tc.cold || h.agent.standbyPool.anonymous(vm.NativeID) {
				t.Fatalf("consumed birth reused or wrong fallback count %d", e.cold.Load())
			}
			var b strings.Builder
			mustOK(t, h.agent.WriteRuntimeMetrics(t.Context(), &b))
			if !strings.Contains(b.String(), `cellglen_standby_claims_total{stage="`+tc.stage+`"} 1`) || strings.Contains(b.String(), vm.NativeID) || strings.Contains(b.String(), vm.TemplateID) {
				t.Fatalf("bad standby metric projection: %s", b.String())
			}
			if tc.cold != 0 && !strings.Contains(b.String(), `cellglen_standby_fallbacks_total{stage="`+tc.stage+`"} 1`) {
				t.Fatal("missing proven fallback counter")
			}
			var claims int
			for _, span := range trace.Spans() {
				if span.Category == phasetrace.CategoryCreate && span.Name == "standby_claim" {
					claims++
				}
			}
			if claims != 1 {
				t.Fatalf("claim spans: %v", trace.Spans())
			}
		})
	}
}

func TestStandbyCloseJoinsFillerBeforeJournalDisposal(t *testing.T) {
	h, e, _ := standbyHarness(t)
	e.afterPrepare = func(ctx context.Context) { <-ctx.Done() }
	service, err := NewLocal(h.cfg, e, h.resources)
	mustOK(t, err)
	h.agent = service.(*Agent)
	select {
	case <-e.prepared:
	case <-time.After(4 * time.Second):
		t.Fatal("no in-flight preparation")
	}
	if h.resources.Admission(1000, 64<<20).Accepting {
		t.Fatal("credited a fill before publication")
	}
	mustOK(t, h.agent.Close())
	if retained, err := h.resources.HasResponsibility(); err != nil || retained || len(e.retired) != 1 {
		t.Fatalf("late fill escaped shutdown: retained=%v err=%v", retained, err)
	}
}

func TestStandbyDrains(t *testing.T) {
	for _, transition := range []string{"close", "policy", "fence"} {
		t.Run(transition, func(t *testing.T) {
			h, e, _ := standbyHarness(t)
			e.onRetire = func(ctx context.Context) error {
				if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil || h.agent.journal.db.PingContext(ctx) != nil {
					return errors.New("drain had no live deadline or journal")
				}
				if transition == "close" && h.agent.lifeCtx.Err() == nil {
					return errors.New("agent still running")
				}
				return nil
			}
			vm := openStandby(t, h, e)
			switch transition {
			case "close":
				mustOK(t, h.agent.Close())
			case "policy":
				mustOK(t, h.agent.ApplyPolicy(t.Context(), NodePolicy{Version: 1, MaxInstances: 10, MaxSnapshots: 10, Draining: true}))
			case "fence":
				h.agent.selfFence()
			}
			select {
			case id := <-e.retired:
				if id != vm.NativeID {
					t.Fatal("wrong drain target")
				}
			default:
				t.Fatal("transition returned before settlement")
			}
			setWallTime(h.agent, time.Now().Add(time.Minute))
			h.agent.standbyPool.fill(t.Context())
			if retained, err := h.resources.HasResponsibility(); err != nil || retained || len(e.prepared) != 0 {
				t.Fatalf("standby retained or replenished: %v %v", retained, err)
			}
		})
	}
}
