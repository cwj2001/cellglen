package nodeagent

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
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

// The agent exercises the real queues, sampler, ledger and journal. The
// simulated native inventory uses test-owned children only for birth proofs.
type standbyTestEngine struct {
	*catalogStateEngine
	resources      *worker.NodeResources
	prepared       chan *worker.Standby
	retired        chan string
	claimed        chan string
	cold           atomic.Int32
	lookups        atomic.Int32
	proofs         atomic.Int32
	claimErr       error
	fenceAnonymous bool
	acquireCold    bool
	newBirth       func() (worker.RunIdentity, string, error)
	onSpawn        func(context.Context, context.Context)
	onClaim        func(context.Context)
	onProof        func(context.Context, string)
	afterPrepare   func(context.Context)
	onEligible     func()
	onRetire       func(context.Context) error
	reclaim        func(context.Context) bool
}

func (e *standbyTestEngine) SetStandbySlotReclaimer(reclaim func(context.Context) bool) {
	e.reclaim = reclaim
}

func (e *standbyTestEngine) StandbyTemplate(id, identity string) (worker.TemplateMetadata, bool) {
	e.lookups.Add(1)
	m := e.catalog[0]
	return m, m.ID == id && m.ManifestSHA256 == identity
}

func (e *standbyTestEngine) AirGappedEligible(i core.Instance) bool {
	if e.onEligible != nil {
		e.onEligible()
	}
	return len(i.Ports) == 1 && i.Ports[0].GuestPort == core.EnvdPort
}

func (e *standbyTestEngine) PrepareStandby(ctx context.Context, native, id, identity string) (*worker.Standby, error) {
	m := e.catalog[0].Manifest
	g := worker.StandbyGeometry{VCPUs: m.VCPUs, MemoryBytes: int64(m.MemMiB) << 20}
	claim, err := e.resources.AcquireStandby(ctx, native, e.cfg.Home, g)
	if err != nil {
		return nil, err
	}
	birth, exe, err := e.newBirth()
	if err == nil {
		err = claim.BeginNative()
	}
	if err == nil {
		if e.onSpawn != nil {
			ack, cancel := e.cfg.StandbySpawnACK(ctx)
			e.onSpawn(ctx, ack)
			cancel()
		}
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

// The simulated helper, like the real fenced remover, has no live-stop
// authority. Only an independently observed exit can release the ledger.
func (e *standbyTestEngine) RemoveFenced(ctx context.Context, i core.Instance) error {
	e.proofs.Add(1)
	if e.onProof != nil {
		e.onProof(ctx, i.ID)
	}
	if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil {
		return errors.New("missing bounded absence proof")
	}
	e.mu.Lock()
	_, live := e.live[i.ID]
	e.mu.Unlock()
	if live || !e.resources.OwnsAnonymousStandby(i.ID) {
		return errors.New("anonymous death unproven")
	}
	return e.resources.ConfirmAbsent(i.ID, e.cfg.Home)
}

func (e *standbyTestEngine) observeExit(id string) {
	e.mu.Lock()
	delete(e.live, id)
	e.mu.Unlock()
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

func (e *standbyTestEngine) ProvisionStandby(ctx context.Context, i core.Instance, s core.Storage, vm *worker.Standby, reservation *worker.StandbyReservation) (core.LifecycleResult, error) {
	e.claimed <- vm.NativeID
	if e.onClaim != nil {
		e.onClaim(ctx)
	}
	reservation.Release()
	if e.fenceAnonymous {
		if err := e.resources.RestoreCustodyFence(ctx, vm.NativeID); err != nil {
			return core.LifecycleResult{}, err
		}
		// The worker proved the tenant never acquired the birth, but
		// retained the anonymous owner on contradictory retirement proof.
		return core.LifecycleResult{}, &Error{Code: "execution_failed", Cleaned: true}
	}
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
	if !e.acquireCold {
		return e.stateEngine.Provision(ctx, i, s)
	}
	claim, err := e.resources.Acquire(ctx, i.ID, e.cfg.Home, e.resources.StartupCPUDemand(i.CPUCount), int64(i.MemoryMB)<<20)
	if err != nil {
		return core.LifecycleResult{}, err
	}
	result, err := e.stateEngine.Provision(ctx, i, s)
	return result, errors.Join(err, claim.Finish(false, false))
}

func standbyTestBirths(t *testing.T) func() (worker.RunIdentity, string, error) {
	t.Helper()
	// All children block reading the same empty pipe. Closing its writer
	// lets only these test-owned processes exit; the timeout is a backstop.
	reader, writer, err := os.Pipe()
	mustOK(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	var children []*exec.Cmd
	t.Cleanup(func() {
		forceExit := time.AfterFunc(2*time.Second, cancel)
		defer cancel()
		defer forceExit.Stop()
		if err := errors.Join(writer.Close(), reader.Close()); err != nil {
			t.Error(err)
		}
		mu.Lock()
		owned := children
		mu.Unlock()
		for _, child := range owned {
			if err := child.Wait(); err != nil {
				t.Error(err)
			}
		}
	})
	return func() (worker.RunIdentity, string, error) {
		child := exec.CommandContext(ctx, "cat")
		child.Stdin = reader
		if err := child.Start(); err != nil {
			return worker.RunIdentity{}, "", err
		}
		mu.Lock()
		children = append(children, child)
		mu.Unlock()
		run, alive, err := firecracker.ProcessIdentity(child.Process.Pid)
		if err != nil {
			return worker.RunIdentity{}, "", err
		}
		if !alive {
			return worker.RunIdentity{}, "", errors.New("missing test process birth")
		}
		return worker.RunIdentity{PID: uint32(run.PID), StartTicks: run.StartTicks, UID: uint32(os.Getuid())}, child.Path, nil
	}
}

func standbyHarness(t *testing.T) (*harness, *standbyTestEngine, *staticDiskObservationSource) {
	t.Helper()
	return standbyHarnessWithRAM(t, 64<<20)
}

func standbyHarnessWithRAM(t *testing.T, bytes int64) (*harness, *standbyTestEngine, *staticDiskObservationSource) {
	t.Helper()
	return standbyHarnessWithCapacity(t, 4, bytes)
}

func standbyHarnessWithCapacity(t *testing.T, cpus int, bytes int64) (*harness, *standbyTestEngine, *staticDiskObservationSource) {
	t.Helper()
	source := &staticDiskObservationSource{obs: worker.ResourceObservation{CPUCount: cpus, MemoryAvailableBytes: 12 << 30, MemoryTotalBytes: 16 << 30}}
	cfg := worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: bytes, MemoryPolicy: worker.Guaranteed}
	r, err := worker.NewNodeResourcesWithObservationSource(cfg, source)
	mustOK(t, err)
	t.Cleanup(func() { mustOK(t, r.Close()) })
	newBirth := standbyTestBirths(t) // keep test births alive until h.stop has drained the pool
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
		resources: r, newBirth: newBirth, prepared: make(chan *worker.Standby, 4), retired: make(chan string, 4), claimed: make(chan string, 4)}
	waitBalloonCapacity(t, &Agent{resources: r})
	return h, e, source
}

func openStandby(t *testing.T, h *harness, e *standbyTestEngine) *worker.Standby {
	t.Helper()
	return openStandbys(t, h, e, 1)[0]
}

func openStandbys(t *testing.T, h *harness, e *standbyTestEngine, count int) []*worker.Standby {
	t.Helper()
	service, err := NewLocal(h.cfg, e, h.resources)
	mustOK(t, err)
	h.agent = service.(*Agent)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	births := make([]*worker.Standby, count)
	for i := range births {
		select {
		case births[i] = <-e.prepared:
		case <-ctx.Done():
			t.Fatalf("prepared %d/%d standbys: %+v", i, count, h.resources.Status())
		}
	}
	p := h.agent.standbyPool
	p.mu.Lock()
	fill := p.filling
	last := p.findLocked(births[count-1].NativeID)
	published := last != nil && last.state == standbyReady
	p.mu.Unlock()
	if published && fill != nil {
		t.Fatal("published standby still advertised as preemptible")
	}
	if fill != nil {
		_, err := fill.wait(ctx)
		mustOK(t, err)
	}
	for _, vm := range births {
		p.mu.Lock()
		entry := p.findLocked(vm.NativeID)
		ready := entry != nil && entry.state == standbyReady
		p.mu.Unlock()
		if !ready || !h.resources.OwnsAnonymousStandby(vm.NativeID) || !strings.HasPrefix(vm.NativeID, "sb-") || len(vm.NativeID) != 35 {
			t.Fatalf("standby not published with native custody: %v", vm)
		}
	}
	return births
}

func TestStandbyEligibility(t *testing.T) {
	h, e, _ := standbyHarness(t)
	p := newStandbyPool(&Agent{cfg: h.cfg, resources: h.resources}, e)
	m := e.catalog[0]
	i := core.Instance{ID: "create", StorageMode: "none", TemplateID: m.ID, CPUCount: 1, MemoryMB: 64, DiskSizeMB: 256,
		Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}}
	if !p.eligible(t.Context(), i, core.Storage{}, &CreateRequest{}, m.ManifestSHA256) {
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
		if p.eligible(t.Context(), changed, core.Storage{}, &req, m.ManifestSHA256) {
			t.Errorf("eligible after changing %s", tc.name)
		}
	}
	limited := worker.WithEffectiveQoS(t.Context(), qos.WorkloadQoS{NetworkConnLimit: &egress.ConnLimit{MaxConcurrentConns: 1}})
	if p.eligible(limited, i, core.Storage{}, &CreateRequest{}, m.ManifestSHA256) ||
		p.eligible(t.Context(), i, core.Storage{}, &CreateRequest{}, testTemplateDigest("other")) {
		t.Fatal("accepted effective connection limit or another generation")
	}
	existing := worker.WithVolumeMountMode(t.Context(), worker.MountRequireExisting)
	if p.eligible(existing, i, core.Storage{}, &CreateRequest{}, m.ManifestSHA256) ||
		p.eligible(t.Context(), i, core.Storage{Bucket: "data"}, &CreateRequest{}, m.ManifestSHA256) {
		t.Fatal("accepted an existing mount or actual storage on an air-gapped standby")
	}
}

func TestStandbyNetworkEligibility(t *testing.T) {
	h, e, _ := standbyHarness(t)
	m := e.catalog[0]
	e.catalog[0].Manifest.Vsock = false
	a := &Agent{cfg: h.cfg, resources: h.resources}
	p := newStandbyPool(a, e)
	i := core.Instance{ID: "create", StorageMode: "none", TemplateID: m.ID, CPUCount: 1, MemoryMB: 64, DiskSizeMB: 256,
		Ports:  []core.PortMapping{{GuestPort: core.EnvdPort}},
		Egress: egress.Captured{Request: egress.Request{Native: &egress.Selection{Mode: egress.Deny}}}}
	if p.eligible(t.Context(), i, core.Storage{}, &CreateRequest{}, m.ManifestSHA256) {
		t.Fatal("networked standby eligible without direct peer access")
	}
	a.directPeer = admissionPeerEngine{h.engine}
	if !p.eligible(t.Context(), i, core.Storage{}, &CreateRequest{}, m.ManifestSHA256) {
		t.Fatal("networked standby rejected default-deny workload eligible for vsock")
	}

	rule := egress.Rule{CIDR: netip.MustParsePrefix("198.51.100.1/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}
	domain := egress.DomainRule{Domain: "api.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}
	for _, tc := range []struct {
		name      string
		selection egress.Selection
	}{
		{"allow", egress.Selection{Mode: egress.Allow}},
		{"deny", egress.Selection{Mode: egress.Deny}},
		{"numeric allowlist", egress.Selection{Mode: egress.Allowlist, Rules: []egress.Rule{rule}}},
		{"domain allowlist", egress.Selection{Mode: egress.Allowlist, Domains: []egress.DomainRule{domain}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selection := tc.selection
			published := i
			published.Ports = []core.PortMapping{{GuestPort: core.EnvdPort}, {GuestPort: 443}}
			published.Egress = egress.Captured{
				Request: egress.Request{Native: &selection}, Effective: selection.Rules, Domains: selection.Domains, IPv6: true,
			}
			ctx := worker.WithEffectiveQoS(t.Context(), qos.WorkloadQoS{
				DriveRateLimit:   &qos.TokenBucketLimit{BytesPerSec: 1 << 20},
				NetworkRateLimit: &qos.NetworkRateLimitConfig{RX: &qos.TokenBucketLimit{BytesPerSec: 1 << 20}},
				NetworkConnLimit: &egress.ConnLimit{MaxConcurrentConns: 5},
			})
			if !p.eligible(ctx, published, core.Storage{}, &CreateRequest{}, m.ManifestSHA256) {
				t.Fatal("rejected static egress with direct published ports and pacing")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*core.Instance, *CreateRequest, *core.Storage, *context.Context)
	}{
		{"broker hosts", func(i *core.Instance, _ *CreateRequest, _ *core.Storage, _ *context.Context) {
			i.Egress.BrokerHosts = []string{"broker.example.com"}
		}},
		{"captured credential routes", func(i *core.Instance, _ *CreateRequest, _ *core.Storage, _ *context.Context) {
			i.Egress.CredentialRoutes = []string{"route"}
		}},
		{"requested credential routes", func(i *core.Instance, _ *CreateRequest, _ *core.Storage, _ *context.Context) {
			i.Egress.Request.Native = &egress.Selection{Mode: egress.Allowlist, CredentialRoutes: []string{"route"}}
		}},
		{"legacy host port", func(i *core.Instance, _ *CreateRequest, _ *core.Storage, _ *context.Context) {
			i.Ports = append([]core.PortMapping{{GuestPort: 443, HostPort: 26443}}, i.Ports...)
		}},
		{"non-none storage", func(i *core.Instance, _ *CreateRequest, _ *core.Storage, _ *context.Context) {
			i.StorageMode = "binding"
		}},
		{"actual storage", func(_ *core.Instance, _ *CreateRequest, s *core.Storage, _ *context.Context) {
			s.Bucket = "data"
		}},
		{"required existing mount", func(_ *core.Instance, _ *CreateRequest, _ *core.Storage, ctx *context.Context) {
			*ctx = worker.WithVolumeMountMode(*ctx, worker.MountRequireExisting)
		}},
		{"volume attachments", func(_ *core.Instance, r *CreateRequest, _ *core.Storage, _ *context.Context) {
			r.Volumes = []VolumeAttachmentRequest{{}}
		}},
		{"shared dirs", func(_ *core.Instance, r *CreateRequest, _ *core.Storage, _ *context.Context) {
			r.SharedDirs = []firecracker.SharedDirMountSpec{{}}
		}},
		{"deterministic", func(_ *core.Instance, r *CreateRequest, _ *core.Storage, _ *context.Context) {
			r.Deterministic = &DeterministicRolloutSpec{}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed, req, storage, ctx := i, CreateRequest{}, core.Storage{}, t.Context()
			tc.change(&changed, &req, &storage, &ctx)
			if p.eligible(ctx, changed, storage, &req, m.ManifestSHA256) {
				t.Fatal("ineligible create could pop a networked standby")
			}
		})
	}
}

func TestStandbyNetworkFillAdmission(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		networked, direct    bool
		fenced, fenceOnSpawn bool
		wantPrepared, ready  bool
	}{
		{name: "legacy networked", networked: true},
		{name: "fenced networked", networked: true, direct: true, fenced: true},
		{name: "fenced during prepare", networked: true, direct: true, fenceOnSpawn: true, wantPrepared: true},
		{name: "direct networked", networked: true, direct: true, wantPrepared: true, ready: true},
		{name: "fenced legacy vsock", fenced: true, wantPrepared: true, ready: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, e, _ := standbyHarness(t)
			m := &e.catalog[0]
			m.Manifest.Vsock = !tc.networked
			p := manualStandbyPool(t, h, e)
			if tc.direct {
				p.agent.directPeer = admissionPeerEngine{h.engine}
			}
			fence := func() {
				p.agent.mu.Lock()
				p.agent.egressAdmissionFence = "egress_ceiling_changed_requires_drain"
				p.agent.mu.Unlock()
			}
			if tc.fenced {
				fence()
			}
			if tc.fenceOnSpawn {
				e.afterPrepare = func(context.Context) { fence() }
			}
			if got := p.fill(t.Context()); got != tc.ready {
				t.Fatalf("fill = %v, want %v", got, tc.ready)
			}
			if got := len(e.prepared) == 1; got != tc.wantPrepared {
				t.Fatalf("prepared = %v, want %v", got, tc.wantPrepared)
			}
			if !tc.wantPrepared {
				return
			}
			vm := <-e.prepared
			if got := h.resources.OwnsAnonymousStandby(vm.NativeID); got != tc.ready {
				t.Fatalf("retained standby = %v, want %v", got, tc.ready)
			}
			if tc.ready {
				mustOK(t, p.drain(t.Context()))
			} else if len(e.retired) != 1 || <-e.retired != vm.NativeID {
				t.Fatal("fill that crossed the fence was not retired")
			}
		})
	}
}

func TestStandbyNetworkClaimAdmission(t *testing.T) {
	h, e, _ := standbyHarness(t)
	e.catalog[0].Manifest.Vsock = false
	p := manualStandbyPool(t, h, e)
	p.agent.directPeer = admissionPeerEngine{h.engine}
	if !p.fill(t.Context()) {
		t.Fatal("failed to fill networked standby")
	}
	vm := <-e.prepared
	p.agent.mu.Lock()
	p.agent.egressAdmissionFence = "egress_ceiling_changed_requires_drain"
	p.agent.mu.Unlock()
	if entry, reservation := p.TryClaim(t.Context(), vm.TemplateID, vm.TemplateIdentity, "fenced"); entry != nil || reservation != nil {
		if reservation != nil {
			reservation.Release()
		}
		t.Fatal("reserved a networked standby after egress admission closed")
	}
	p.agent.mu.Lock()
	p.agent.egressAdmissionFence = ""
	p.agent.mu.Unlock()
	entry, reservation := p.TryClaim(t.Context(), vm.TemplateID, vm.TemplateIdentity, "unfenced")
	if reservation == nil {
		t.Fatal("fenced claim consumed the untransferred standby")
	}
	reservation.Release()
	if entry == nil || entry.vm.NativeID != vm.NativeID {
		t.Fatal("reserved the wrong standby after reopening egress admission")
	}
	mustOK(t, e.RetireStandby(t.Context(), entry.vm))
	p.mu.Lock()
	p.finishLocked(entry, nil)
	p.mu.Unlock()
}

func TestStandbyHandoffPanicReleasesReservation(t *testing.T) {
	h, e, _ := standbyHarness(t)
	p := manualStandbyPool(t, h, e)
	p.agent.standbyPool = p
	if !p.fill(t.Context()) {
		t.Fatal("standby not prepared")
	}
	vm := <-e.prepared
	i := core.Instance{ID: "handoff", StorageMode: "none", TemplateID: vm.TemplateID,
		CPUCount: 1, MemoryMB: 64, DiskSizeMB: 256, Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}}
	fault := errors.New("handoff interrupted")
	e.onClaim = func(context.Context) { panic(fault) }
	func() {
		defer func() {
			if got := recover(); got != fault {
				t.Fatalf("unexpected panic: %v", got)
			}
		}()
		_, _ = p.agent.provision(t.Context(), i, core.Storage{}, &CreateRequest{}, vm.TemplateIdentity)
	}()
	if h.resources.Status().ClaimedCPU != 0 || p.hasCandidate(vm.TemplateID, vm.TemplateIdentity) || e.cold.Load() != 0 {
		t.Fatal("panic leaked the startup grant or replayed the birth")
	}
	p.pause()
	mustOK(t, p.drain(t.Context()))
	if len(e.retired) != 1 || <-e.retired != vm.NativeID {
		t.Fatal("panic left the claiming birth outside guarded retirement")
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
		{"pre-transfer", false, worker.ErrStandbyNotTransferred, 0, "transfer"},
		{"queued-after-pop", false, worker.ErrResourceUnavailable, 0, "failed"},
		{"rejection-proof", false, worker.ErrStandbyRejected, 1, "rejected"},
		{"response-lost", false, disposition{}, 0, "failed"},
		{"tenant-fence", false, &Error{Pending: true, Started: true, CustodyUnknown: true}, 0, "fenced"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, e, _ := standbyHarness(t)
			e.claimErr = tc.failure
			vm := openStandby(t, h, e)
			q := h.request()
			q.StorageMode, q.StorageBindingID, q.Async = "none", "", tc.async
			trace := phasetrace.NewRecorder("launch", 64)
			i, err := h.agent.Create(phasetrace.WithRecorder(t.Context(), trace), q)
			if tc.stage == "failed" || tc.stage == "transfer" || tc.stage == "fenced" {
				requirePending(t, err)
				if tc.stage == "fenced" && !h.agent.hasUnknownCustody(q.ID) {
					t.Fatal("tenant fence not retained by the agent")
				}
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
			if tc.stage == "fenced" && !strings.Contains(b.String(), `cellglen_standby_pool{state="fenced"} 0`) {
				t.Fatal("tenant fence consumed anonymous pool bounds")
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

func TestStandbyAnonymousFenceLeavesLogicalBindingTerminal(t *testing.T) {
	h, e, _ := standbyHarness(t)
	e.fenceAnonymous = true
	vm := openStandby(t, h, e)
	q := h.request()
	q.StorageMode, q.StorageBindingID = "none", ""
	_, err := h.agent.Create(t.Context(), q)
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Pending || !refusal.Cleaned || refusal.CustodyUnknown || e.cold.Load() != 0 {
		t.Fatalf("anonymous retirement failure reached tenant custody or replay: %v", err)
	}
	_, phase, err := h.agent.journal.instance(q.ID)
	mustOK(t, err)
	if phase != "removed" || h.agent.hasUnknownCustody(q.ID) || !h.resources.NativeCustodyUnknown(vm.NativeID) {
		t.Fatalf("unexpected ownership after transfer refusal: phase=%s", phase)
	}
	var fenced bool
	mustOK(t, h.agent.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM authority WHERE key=?)", custodyUnknownKey+q.ID).Scan(&fenced))
	if fenced {
		t.Fatal("logical fence persisted for an untransferred birth")
	}
	e.observeExit(vm.NativeID)
	mustOK(t, h.agent.Close())
}

func TestStandbyBurstSkipsPopUntilFIFOHeadClears(t *testing.T) {
	h, e, _ := standbyHarnessWithRAM(t, 256<<20)
	vm := openStandby(t, h, e)
	r := h.resources
	busy, err := r.Acquire(t.Context(), "busy", e.cfg.Home, 3000, 64<<20)
	mustOK(t, err)
	defer busy.Finish(false, false)
	// One vCPU remains, enough for this takeover but not the queued head.
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		claim, err := r.Acquire(ctx, "head", e.cfg.Home, 2000, 64<<20)
		if err == nil {
			err = claim.Finish(false, false)
		}
		done <- err
	}()
	for r.Status().Waiting == 0 {
		select {
		case err := <-done:
			t.Fatalf("expected a queued head, got %v", err)
		case <-time.After(time.Millisecond):
		}
	}
	q := h.request()
	q.StorageMode, q.StorageBindingID = "none", ""
	_, err = h.agent.Create(t.Context(), q)
	mustOK(t, err)
	if e.cold.Load() != 1 || len(e.claimed) != 0 || !h.agent.standbyPool.hasCandidate(vm.TemplateID, vm.TemplateIdentity) {
		t.Fatal("busy FIFO consumed the prepared standby")
	}
	mustOK(t, busy.Finish(false, false))
	mustOK(t, <-done)
	q = h.request()
	q.StorageMode, q.StorageBindingID = "none", ""
	_, err = h.agent.Create(t.Context(), q)
	mustOK(t, err)
	if len(e.claimed) != 1 || <-e.claimed != vm.NativeID || e.cold.Load() != 1 {
		t.Fatal("retained standby unavailable after the burst")
	}
}

func TestStandbyColdMissSkipsTemplateProbe(t *testing.T) {
	h, e, _ := standbyHarness(t)
	h.cfg.StandbyPool.Templates[0].TemplateID = "not-resident"
	s, err := NewLocal(h.cfg, e, h.resources)
	mustOK(t, err)
	h.agent = s.(*Agent)
	q := h.request()
	q.StorageMode, q.StorageBindingID = "none", ""
	_, err = s.Create(t.Context(), q)
	mustOK(t, err)
	if e.cold.Load() != 1 || e.lookups.Load() != 0 {
		t.Fatal("unconfigured create probed standby artifacts")
	}
}

func (e *standbyTestEngine) FencedStandby(_ context.Context, id string) (bool, error) {
	return e.resources.OwnsAnonymousStandby(id) && e.resources.NativeCustodyUnknown(id), nil
}

func TestStandbyRestartRetainedOwnerBlocksRefill(t *testing.T) {
	h, e, _ := standbyHarnessWithRAM(t, 256<<20)
	m := e.catalog[0]
	vm, err := e.PrepareStandby(t.Context(), "sb-"+randomID()[:32], m.ID, m.ManifestSHA256)
	mustOK(t, err)
	<-e.prepared
	mustOK(t, h.resources.RestoreCustodyFence(t.Context(), vm.NativeID))
	s, err := NewLocal(h.cfg, e, h.resources)
	mustOK(t, err)
	h.agent = s.(*Agent)
	p := h.agent.standbyPool
	if !p.anonymous(vm.NativeID) || p.fill(t.Context()) || len(e.prepared) != 0 {
		t.Fatal("restart ignored retained anonymous custody despite the one-slot cap")
	}
	now := time.Now()
	setWallTime(h.agent, now)
	p.reconcileFences(t.Context())
	before := e.proofs.Load()
	if before == 0 || !h.resources.NativeCustodyUnknown(vm.NativeID) || len(e.retired) != 0 {
		t.Fatal("live recovered birth was not retained under guarded proof")
	}
	e.observeExit(vm.NativeID)
	p.reconcileFences(t.Context())
	if e.proofs.Load() != before || !h.resources.OwnsAnonymousStandby(vm.NativeID) {
		t.Fatal("repeated proof bypassed backoff")
	}
	setWallTime(h.agent, now.Add(time.Minute))
	select {
	case next := <-e.prepared:
		if next.NativeID == vm.NativeID || h.resources.OwnsAnonymousStandby(vm.NativeID) || e.proofs.Load() <= before {
			t.Fatal("refill preceded guarded settlement of the retained birth")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("monitor did not settle dead custody and resume refill")
	}
}

func TestStandbyCloseWaitsForDispatchedSpawnACK(t *testing.T) {
	h, e, _ := standbyHarness(t)
	dispatched := make(chan struct{})
	lifetime := make(chan context.Context, 1)
	e.onSpawn = func(prepare, ack context.Context) {
		close(dispatched)
		life := <-lifetime
		<-life.Done()
		deadline, bounded := ack.Deadline()
		operation, _ := prepare.Deadline()
		if !errors.Is(prepare.Err(), context.Canceled) || ack.Err() != nil || !bounded || deadline.After(operation) {
			t.Errorf("shutdown abandoned or extended dispatched spawn: prepare=%v ack=%v deadline=%v", prepare.Err(), ack.Err(), deadline)
		}
	}
	s, err := NewLocal(h.cfg, e, h.resources)
	mustOK(t, err)
	h.agent = s.(*Agent)
	lifetime <- h.agent.lifeCtx
	select {
	case <-dispatched:
	case <-time.After(4 * time.Second):
		t.Fatal("spawn was not dispatched")
	}
	mustOK(t, s.Close())
	if len(e.prepared) != 1 || len(e.retired) != 1 || (<-e.prepared).NativeID != <-e.retired {
		t.Fatal("shutdown did not register and retire the exact dispatched birth")
	}
	if retained, err := h.resources.HasResponsibility(); err != nil || retained {
		t.Fatalf("shutdown left native custody: retained=%v err=%v", retained, err)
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
