//go:build linux

package worker

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/mattn/go-sqlite3"
)

type fcStandbyTestDriver struct {
	fcAbsentDriver
	mu                            sync.Mutex
	status                        firecracker.Status
	birth                         fcRun
	fills, resumes, stops, cleans int
	downs                         int
	claimConfig                   firecracker.ClaimConfiguration
	networkDriver                 *fcDriverAdapter
	prepareError, cleanError      error
	prepareWithoutBirth           bool
	prepareDead                   bool
	beforeClone                   func()
	claim                         func() error
	prepared                      func(fcSnapshot, string, fcNetwork)
	afterSpawn                    func(context.Context, context.Context) error
	statusError                   func(string, firecracker.Status) error
	proofReader                   *standbyProcessProofReader
}

func (d *fcStandbyTestDriver) Status(ctx context.Context, id string) (firecracker.Status, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return firecracker.Status{}, err
	}
	var st firecracker.Status
	if id == testStandbyID {
		st = d.status
	}
	if d.statusError != nil {
		if err := d.statusError(id, st); err != nil {
			return firecracker.Status{}, err
		}
	}
	return st, nil
}

func (d *fcStandbyTestDriver) PrepareStandby(ctx, ackCtx context.Context, id string, snapshot fcSnapshot, disk string, network fcNetwork, placement RuntimeCPUPlacement) (fcRun, error) {
	if id != testStandbyID || network.Index == 0 || network.Vsock != (snapshot.Vsock != nil) ||
		snapshot.SharedFSSock != "" || len(snapshot.VolumePaths) != 0 || snapshot.Rewind ||
		network.Vsock && network.Namespace != "" || !network.Vsock && (network.Namespace == "" || d.networkDriver == nil) {
		return fcRun{}, errors.New("invalid standby spawn")
	}
	if d.prepared != nil {
		d.prepared(snapshot, disk, network)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.fills++
	d.status = firecracker.Status{Run: firecracker.RunIdentity(d.birth), Slot: network.Index, Alive: !d.prepareDead, AirGapped: network.Vsock}
	if !network.Vsock {
		return d.networkDriver.PrepareStandby(ctx, ackCtx, id, snapshot, disk, network, placement)
	}
	if d.afterSpawn != nil {
		if err := d.afterSpawn(ctx, ackCtx); err != nil {
			return fcRun{}, err
		}
	}
	if d.prepareWithoutBirth {
		return fcRun{}, d.prepareError
	}
	return d.birth, d.prepareError
}

func (d *fcStandbyTestDriver) ClaimStandbyNetwork(ctx context.Context, id string, slot int, run firecracker.RunIdentity, plan firecracker.NetworkPlan) (firecracker.NetworkResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if id != testStandbyID || slot != d.status.Slot || run != d.status.Run || !d.status.Alive || d.status.AirGapped || d.networkDriver == nil {
		return firecracker.NetworkResult{}, errors.New("network claim did not target exact networked birth")
	}
	result, err := d.networkDriver.ClaimStandbyNetwork(ctx, id, slot, run, plan)
	if firecracker.ClaimRejected(err) {
		d.status.Alive = false
	}
	return result, err
}

func (d *fcStandbyTestDriver) ClaimStandby(ctx context.Context, id string, slot int, run firecracker.RunIdentity, config firecracker.ClaimConfiguration) error {
	d.mu.Lock()
	if id != testStandbyID || slot != d.status.Slot || run != d.status.Run || !d.status.Alive {
		d.mu.Unlock()
		return errors.New("claim did not target exact birth")
	}
	d.resumes++
	d.claimConfig = config
	d.mu.Unlock()
	if d.claim != nil {
		return d.claim()
	}
	if d.networkDriver != nil {
		return d.networkDriver.ClaimStandby(ctx, id, slot, run, config)
	}
	return nil
}

func (d *fcStandbyTestDriver) StopForRewind(_ context.Context, id string, slot int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if id != testStandbyID || d.status.Slot != slot || !d.status.Alive {
		return errors.New("invalid stop target")
	}
	d.stops++
	d.status.Alive = false
	return nil
}

func (d *fcStandbyTestDriver) CleanDeadSlot(_ context.Context, id string, slot int, run firecracker.RunIdentity) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if id != testStandbyID || d.status.Slot != slot || d.status.Run != run || d.status.Alive || !d.status.AirGapped {
		return errors.New("invalid dead-slot cleanup target")
	}
	d.cleans++
	if d.cleanError != nil {
		return d.cleanError
	}
	d.status = firecracker.Status{}
	return nil
}

func (d *fcStandbyTestDriver) DownDeadNetwork(ctx context.Context, id string, slot int, run firecracker.RunIdentity) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if id != testStandbyID || d.status.Slot != slot || d.status.Run != run || d.status.Alive || d.status.AirGapped || d.networkDriver == nil {
		return errors.New("invalid dead network cleanup target")
	}
	d.downs++
	if err := d.networkDriver.DownDeadNetwork(ctx, id, slot, run); err != nil {
		return err
	}
	d.status = firecracker.Status{}
	return nil
}

// These are distinct paths. Takeover cleanup must not use a broad kill;
// the lost transfer ACK test also exercises PR 1's own protected removal.
func (d *fcStandbyTestDriver) KillSlot(ctx context.Context, id string, slot int) error {
	d.kills++
	st, err := d.Status(ctx, id)
	if err != nil {
		return err
	}
	if st.Alive {
		if err := d.StopForRewind(ctx, id, slot); err != nil {
			return err
		}
	}
	return d.CleanDeadSlot(ctx, id, slot, st.Run)
}

func (*fcStandbyTestDriver) KillUFFDRun(context.Context, string, int, firecracker.RunIdentity) error {
	return errors.New("standby passed to pager kill")
}

func (*fcStandbyTestDriver) RestoreWithUFFD(context.Context, string, fcSnapshot, string, fcNetwork, RuntimeCPUPlacement, string) (fcRun, error) {
	return fcRun{}, errors.New("standby passed to UFFD restore")
}

func (*fcStandbyTestDriver) ListEntries(context.Context) ([]firecracker.ListEntry, error) {
	return nil, errors.New("unexpected inventory scan")
}

func (d *fcStandbyTestDriver) CloneRootfs(ctx context.Context, src, dst string, verified firecracker.VerifiedRootfs) error {
	if d.beforeClone != nil {
		d.beforeClone()
	}
	return (&firecracker.Driver{}).CloneRootfs(ctx, src, dst, verified)
}

func standbyEngineFixture(t *testing.T, base string) (*Firecracker, *fcStandbyTestDriver, core.Instance, fcValidatedTemplate) {
	t.Helper()
	return standbyEngineWithPolicy(t, base, Guaranteed)
}

func standbyEngineWithPolicy(t *testing.T, base string, memoryPolicy MemoryPolicy) (*Firecracker, *fcStandbyTestDriver, core.Instance, fcValidatedTemplate) {
	t.Helper()
	return standbyEngineForTransport(t, base, memoryPolicy, true)
}

func standbyEngineForTransport(t *testing.T, base string, memoryPolicy MemoryPolicy, vsock bool) (*Firecracker, *fcStandbyTestDriver, core.Instance, fcValidatedTemplate) {
	t.Helper()
	home := t.TempDir()
	r := &standbyProcessProofReader{diskNumericReader: newDiskNumericReader(testDiskFrame())}
	n, err := openNodeResources(NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPolicy: memoryPolicy, MemoryPoolBytes: 8 << 30,
		Disk: testDiskConfig(home),
	}, r, time.Hour)
	fcMust(t, err)
	t.Cleanup(func() { n.Close() })
	n.mu.Lock()
	n.frame = r.sample(time.Now(), n.starting)
	n.publishCapacityLocked()
	n.mu.Unlock()
	for _, dir := range []string{"networks", "vms", "snapshots"} {
		fcMust(t, os.Mkdir(filepath.Join(home, dir), 0700))
	}
	pid := os.Getpid()
	ticks, err := readProcessStartTicks(uint32(pid))
	fcMust(t, err)
	// Use a fixture birth that is provably not the current host process. The
	// numeric proc reader validates it for the production ledger, while the
	// low-level process check won't mistake the test runner for a live VMM.
	d := &fcStandbyTestDriver{birth: fcRun{PID: pid, StartTicks: ticks + 1}, proofReader: r}
	f := &Firecracker{w: &Worker{resources: n, config: Config{Home: home, Firecracker: "/pinned/native", OperationTimeoutSeconds: 3}}, driver: d, maxSlots: 8}
	f.uffd.envLookup = func() string { return string(firecracker.MemBackendFile) }
	f.w.usesVsock = f.usesVsock
	f.w.guestAddr = f.directPeerEndpoint
	hash := strings.Repeat("a", 64)
	m := fctemplate.Manifest{
		Schema: fctemplate.Schema, VCPUs: 1, MemMiB: 128, DiskSizeMB: 8, DrivePath: firecracker.JailDisk,
		Vsock: vsock, VolumeSlots: 1, BaseImageSHA256: base,
		FirecrackerSHA256: hash, KernelSHA256: hash, EnvdSHA256: hash,
		Bootstrap: fctemplate.BootstrapCapabilities{GuestNetwork: "native-v1", ProcessEnvMode: "explicit-v1", InitReady: "init-ready-v1", EnvdVersion: "1.0.0"},
	}
	artifacts, err := os.MkdirTemp(home, "template-")
	fcMust(t, err)
	makeExt4File(t, filepath.Join(artifacts, "rootfs.ext4"), int64(m.DiskSizeMB)<<20, 512)
	fcMust(t, os.WriteFile(filepath.Join(artifacts, "snapshot.mem"), []byte("mm"), 0600))
	fcMust(t, os.WriteFile(filepath.Join(artifacts, "snapshot.state"), []byte("st"), 0600))
	m, err = m.Measure(artifacts)
	fcMust(t, err)
	identity, err := m.Identity()
	fcMust(t, err)
	tpl := fcValidatedTemplate{id: "template", identity: identity, manifest: m, cacheDir: f.templateBundleDir(identity)}
	fcMust(t, os.Rename(artifacts, tpl.cacheDir))
	f.tplMu.Lock()
	tpl.cache = f.templateCacheLocked(identity, 0)
	f.registerTemplateLocked(tpl)
	f.tplMu.Unlock()
	policy, err := egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}, egress.Request{})
	fcMust(t, err)
	i := core.Instance{ID: testLogicalSID, TemplateID: tpl.id, AccessToken: strings.Repeat("x", 32), StorageMode: "none", Egress: policy,
		CPUCount: m.VCPUs, MemoryMB: m.MemMiB, DiskSizeMB: m.DiskSizeMB, EnvVars: map[string]string{"TEST": "tenant"},
		Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 0}}}
	return f, d, i, tpl
}

func mustPrepareStandby(t *testing.T, f *Firecracker, tpl fcValidatedTemplate) *Standby {
	t.Helper()
	standby, err := f.PrepareStandby(t.Context(), testStandbyID, tpl.id, tpl.identity)
	fcMust(t, err)
	assertNativeState(t, f.w.resources, "", nativeStandby)
	return standby
}

func mustReserveStandby(t *testing.T, f *Firecracker, vm *Standby, dest string) *StandbyReservation {
	t.Helper()
	n := f.w.resources
	if !n.PublishStandby(vm.NativeID, vm.Geometry) {
		t.Fatal("failed to publish standby")
	}
	x, ok := n.TryReserveStandby(t.Context(), vm, dest)
	if !ok {
		t.Fatal("failed to reserve standby")
	}
	t.Cleanup(x.Release)
	return x
}

func TestProvisionStandbyRefundsReservationBeforeRetiringInvalidOrigin(t *testing.T) {
	f, d, i, tpl := standbyEngineWithPolicy(t, "", MeasuredHeadroom)
	n := f.w.resources
	vm := mustPrepareStandby(t, f, tpl)
	before := n.Status()
	x := mustReserveStandby(t, f, vm, i.ID)
	n.mu.Lock()
	_, evictable := n.evictableStandbys[vm.NativeID]
	reserved := n.claims[i.ID] == x.lease && n.claims[vm.NativeID] == x.lease && x.lease.transferring &&
		n.startingIdentities[vm.Birth] && n.activeClaims == 1 && n.cpu == n.StartupCPUDemand(i.CPUCount) &&
		n.pending > 0 && n.committed == before.CommittedMemoryBytes+n.pending && !evictable
	n.mu.Unlock()
	if !reserved {
		t.Fatalf("pop did not acquire both identities and the raw startup budget: %+v", n.Status())
	}

	origin, err := f.readVMOriginByNativeID(vm.NativeID)
	fcMust(t, err)
	origin.DetachedBacking = false
	fcMust(t, f.writeVMOrigin(vm.NativeID, origin))
	checked := false
	d.statusError = func(id string, st firecracker.Status) error {
		if id == vm.NativeID && st.Alive {
			n.mu.Lock()
			defer n.mu.Unlock()
			checked = true
			if !n.removingLocked(id) || n.claims[id] != nil || n.claims[i.ID] != nil || n.startingIdentities[vm.Birth] ||
				n.activeClaims != 0 || n.cpu != 0 || n.pending != 0 || n.committed != before.CommittedMemoryBytes ||
				n.committedDiskBytes != before.CommittedDiskBytes || n.committedDiskInodes != before.CommittedDiskInodes {
				t.Error("anonymous retirement began before refunding the takeover grant")
			}
		}
		return nil
	}
	_, err = f.ProvisionStandby(t.Context(), i, core.Storage{}, vm, x)
	if !checked || !errors.Is(err, ErrStandbyNotTransferred) || errors.Is(err, ErrStandbyRejected) ||
		d.resumes != 0 || d.stops != 1 || d.cleans != 1 {
		t.Fatalf("invalid origin did not retire the exact untransferred birth: %v", err)
	}
	assertStandbyRetired(t, f, d, vm)
	assertStandbyLeaseReleased(t, x)
}

func assertStandbyLeaseReleased(t *testing.T, x *StandbyReservation) {
	t.Helper()
	if !x.lease.opMu.TryLock() {
		t.Fatal("standby operation lock stranded")
	}
	x.lease.opMu.Unlock()
	joined := make(chan struct{})
	go func() { x.lease.node.inflight.Wait(); close(joined) }()
	select {
	case <-joined:
	case <-time.After(time.Second):
		t.Fatal("aborted reservation retained the resource shutdown reference")
	}
}

func TestProvisionStandbyMismatchRetiresReservedBirth(t *testing.T) {
	f, d, i, tpl := standbyEngineFixture(t, "")
	vm := mustPrepareStandby(t, f, tpl)
	original := *vm
	x := mustReserveStandby(t, f, vm, i.ID)
	// Mutate the handoff itself; keeping a pointer rather than an independent
	// receipt would now aim cleanup at the wrong slot and process.
	vm.Slot++
	vm.Birth.StartTicks++
	_, err := f.ProvisionStandby(t.Context(), i, core.Storage{}, vm, x)
	if !errors.Is(err, errNativeBinding) || !errors.Is(err, ErrStandbyNotTransferred) ||
		errors.Is(err, ErrStandbyRejected) || d.resumes != 0 || d.stops != 1 || d.cleans != 1 {
		t.Fatalf("mismatched handoff did not retire the reserved birth: %v", err)
	}
	assertStandbyLeaseReleased(t, x)
	assertStandbyRetired(t, f, d, &original)
}

func TestProvisionStandbyWrongEngineRetiresOnlyOriginal(t *testing.T) {
	owner, original, i, tpl := standbyEngineFixture(t, "")
	other, unrelated, _, otherTpl := standbyEngineFixture(t, "")
	vm := mustPrepareStandby(t, owner, tpl)
	otherVM := mustPrepareStandby(t, other, otherTpl)
	x := mustReserveStandby(t, owner, vm, i.ID)
	_, err := other.ProvisionStandby(t.Context(), i, core.Storage{}, otherVM, x)
	if !errors.Is(err, ErrStandbyNotTransferred) || unrelated.stops+unrelated.cleans+unrelated.resumes != 0 {
		t.Fatalf("wrong authority handled the reserved birth: %v", err)
	}
	assertStandbyRetired(t, owner, original, vm)
	assertNativeState(t, other.w.resources, "", nativeStandby)
	fcMust(t, other.RetireStandby(t.Context(), otherVM))
}

func TestProvisionStandbyPanicReleasesLease(t *testing.T) {
	for _, phase := range []string{"authentication", "commit", "resume"} {
		t.Run(phase, func(t *testing.T) {
			f, d, i, tpl := standbyEngineFixture(t, "")
			n := f.w.resources
			vm := mustPrepareStandby(t, f, tpl)
			x := mustReserveStandby(t, f, vm, i.ID)
			fault := errors.New("interrupted " + phase)
			commit := (*sql.Tx).Commit
			switch phase {
			case "authentication":
				d.statusError = func(id string, _ firecracker.Status) error {
					if id == i.ID {
						panic(fault)
					}
					return nil
				}
			case "commit":
				commit = func(tx *sql.Tx) error {
					fcMust(t, tx.Commit())
					panic(fault)
				}
			case "resume":
				d.claim = func() error { panic(fault) }
			}
			func() {
				defer func() {
					if got := recover(); got != fault {
						t.Fatalf("did not propagate the original panic: %v", got)
					}
				}()
				_, _ = f.provisionStandby(t.Context(), i, core.Storage{}, vm, x, commit)
			}()
			assertStandbyLeaseReleased(t, x)
			x.Release()
			switch phase {
			case "authentication":
				if n.cpu != 0 || n.pending != 0 || len(n.startingIdentities)+len(n.claims) != 0 || d.resumes != 0 {
					t.Fatalf("pre-commit panic leaked a grant: %+v", n.Status())
				}
				assertStandbyRetired(t, f, d, vm)
			case "commit":
				if !n.NativeCustodyUnknown(vm.NativeID) || !n.NativeCustodyUnknown(i.ID) ||
					n.claims[vm.NativeID] != x.lease || n.claims[i.ID] != x.lease ||
					!errors.Is(n.ledgerErr, errLedgerCommitUnproven) || d.resumes+d.stops+d.cleans != 0 {
					t.Fatal("unacknowledged commit lost an exclusion or dispatched a native effect")
				}
			case "resume":
				if !n.NativeCustodyUnknown(i.ID) || n.NativeCustodyUnknown(vm.NativeID) ||
					d.resumes != 1 || d.stops+d.cleans != 0 || n.cpu != 0 || n.activeClaims != 0 {
					t.Fatal("uncertain resume was not fenced under logical custody")
				}
			}
		})
	}
}

func assertStandbyRetired(t *testing.T, f *Firecracker, d *fcStandbyTestDriver, standby *Standby) {
	t.Helper()
	n := f.w.resources
	assertNativeState(t, n, "", "")
	st, err := d.Status(t.Context(), standby.NativeID)
	fcMust(t, err)
	if st != (firecracker.Status{}) {
		t.Fatalf("helper still owns retired standby: %+v", st)
	}
	fcMust(t, f.proveNoVMResidue(standby.NativeID))
	var residentRows, diskRows int
	fcMust(t, n.db.QueryRow(`SELECT (SELECT COUNT(*) FROM resident), (SELECT COUNT(*) FROM disk_resident)`).Scan(&residentRows, &diskRows))
	if residentRows != 0 || diskRows != 0 {
		t.Fatalf("standby retained disk or memory: resident=%d disk=%d", residentRows, diskRows)
	}
	network, err := f.reserveSlot("reuse", fcNetwork{Vsock: true, Index: standby.Slot})
	fcMust(t, err)
	if network.Index != standby.Slot {
		t.Fatalf("retired slot not reusable: got %d, want %d", network.Index, standby.Slot)
	}
}

func TestPrepareStandbyAndProvisionThroughReadiness(t *testing.T) {
	f, d, i, tpl := standbyEngineFixture(t, "")
	n := f.w.resources
	d.prepared = func(snapshot fcSnapshot, disk string, network fcNetwork) {
		assertNativeState(t, n, "", nativeFilling)
		if snapshot.Mem != filepath.Join(tpl.cacheDir, "snapshot.mem") || snapshot.State != filepath.Join(tpl.cacheDir, "snapshot.state") ||
			disk != filepath.Join(f.vmDirByNativeID(testStandbyID), "rootfs.ext4") || snapshot.VolumeSlots != tpl.manifest.VolumeSlots || network.Index != f.maxSlots {
			t.Fatalf("wrong paused restore: %+v %+v", snapshot, network)
		}
	}
	tpl.appManifest.Launch = &imagespec.RuntimePlan{Mode: imagespec.ApplicationMode, Command: []string{"app"},
		User: "user", WorkingDir: "/", Readiness: &imagespec.Probe{Kind: "command", Command: []string{"probe"}, TimeoutSeconds: 1}}
	f.tplMu.Lock()
	f.dynamicTemplates[tpl.id] = tpl
	f.tplMu.Unlock()
	var steps []string
	f.w.client = &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
		assertNativeState(t, n, testLogicalSID, nativeClaiming)
		if d.resumes != 1 || r.URL.Host != i.ID+vsockEnvdAddrSuffix {
			t.Fatalf("guest protocol started before resume or used wrong identity: %s", r.URL.Host)
		}
		h := make(http.Header)
		var body io.ReadCloser = http.NoBody
		status := http.StatusNoContent
		switch r.URL.Path {
		case "/init":
			steps = append(steps, "init")
			var init map[string]json.RawMessage
			fcMust(t, json.NewDecoder(r.Body).Decode(&init))
			if string(init["accessToken"]) != `"`+i.AccessToken+`"` || string(init["envVars"]) != `{"TEST":"tenant"}` ||
				len(init["entropySeedBase64"]) == 0 || init["guestNetwork"] != nil || r.Method != http.MethodPost {
				t.Fatal("shared bootstrap lost fresh guest identity")
			}
			h.Set("X-Envd-Process-Env-Mode", "explicit-v1")
			h.Set("X-Envd-Init-Ready", "ready-v1")
			h.Set("X-Envd-Version", tpl.manifest.Bootstrap.EnvdVersion)
		case "/process.Process/Start":
			data, err := io.ReadAll(r.Body)
			fcMust(t, err)
			if len(data) < 5 {
				t.Fatalf("truncated process request: %q", data)
			}
			var request struct {
				Tag     string
				Process struct {
					Envs     map[string]string
					ClearEnv bool
				}
			}
			fcMust(t, json.Unmarshal(data[5:], &request))
			if !request.Process.ClearEnv || !reflect.DeepEqual(request.Process.Envs, i.EnvVars) ||
				r.Header.Get("X-Cellglen-Application-Env") != "broker-v1" {
				t.Fatal("application and readiness must use explicit instance vars and opt in to guest broker vars")
			}
			steps = append(steps, request.Tag)
			status = http.StatusOK
			h.Set("Content-Type", "application/connect+json")
			body = io.NopCloser(bytes.NewReader(bytes.Join([][]byte{
				standbyProcessFrame(`{"event":{"start":{"pid":103}}}`), standbyProcessFrame(`{"event":{"end":{"exitCode":0,"exited":true}}}`),
			}, nil)))
		case "/process.Process/List":
			steps = append(steps, "inventory")
			status = http.StatusOK
			body = io.NopCloser(strings.NewReader(`{"processes":[{"tag":"` + applicationTag + `","pid":103}]}`))
		default:
			t.Fatalf("unexpected bootstrap request: %s", r.URL.Path)
		}
		return &http.Response{StatusCode: status, Header: h, Body: body}, nil
	})}
	standby := mustPrepareStandby(t, f, tpl)
	if standby.NativeID != testStandbyID || standby.Birth.PID != uint32(d.birth.PID) || standby.Birth.StartTicks != d.birth.StartTicks ||
		standby.Geometry.VCPUs != i.CPUCount || standby.Geometry.MemoryBytes != int64(i.MemoryMB)<<20 || standby.Geometry.DiskBytes != tpl.manifest.RootfsBytes ||
		standby.Geometry.DiskInodes != n.SandboxHostInodeDemand() || standby.Geometry.GuestInodes == 0 || len(steps) != 0 {
		t.Fatalf("prepared object lacks exact custody: %+v, guest steps %v", standby, steps)
	}
	drive := &firecracker.DriveRateLimit{OpsPerSec: 500, FastRefillOps: true}
	ctx := WithEffectiveQoS(t.Context(), qos.WorkloadQoS{DriveRateLimit: drive})
	d.claim = func() error {
		assertNativeState(t, n, testLogicalSID, nativeClaiming)
		return nil
	}
	result, err := f.ProvisionStandby(ctx, i, core.Storage{}, standby, mustReserveStandby(t, f, standby, i.ID))
	fcMust(t, err)
	if result.EnvdVersion != tpl.manifest.Bootstrap.EnvdVersion || !slices.Equal(steps, []string{"init", applicationTag, "inventory", "platform-readiness", "inventory"}) ||
		!reflect.DeepEqual(d.claimConfig, firecracker.ClaimConfiguration{DriveRateLimit: drive}) || d.fills != 1 || d.resumes != 1 || d.stops != 0 || d.cleans != 0 {
		t.Fatalf("activation didn't complete shared bootstrap in place: result=%+v steps=%v claim=%+v", result, steps, d.claimConfig)
	}
	assertNativeState(t, n, testLogicalSID, nativeClaimed)
	birth, found, err := n.ResidentRunIdentity(ctx, i.ID, f.w.config.Home)
	fcMust(t, err)
	if !found || birth != standby.Birth || f.vmDir(i.ID) != f.vmDirByNativeID(standby.NativeID) || f.netPath(i.ID) != f.netPathByNativeID(standby.NativeID) {
		t.Fatal("activation lost the original birth or physical paths")
	}
	if err := f.RetireStandby(ctx, standby); !IsIndeterminateCustody(err) || d.stops != 0 || d.cleans != 0 {
		t.Fatalf("stale pool entry removed a logical execution: %v", err)
	}
}

func standbyProcessFrame(payload string) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(payload))), payload...)
}

func TestProvisionStandbyReportsOnlyProvenDisposition(t *testing.T) {
	for _, scenario := range []struct {
		name                                               string
		proof, dead, changed, failClean, unreadable, early bool
		disposition                                        error
		clean, fenced                                      bool
	}{
		{name: "pretransfer-cancel", early: true, disposition: ErrStandbyNotTransferred, clean: true},
		{name: "helper-rejection", proof: true, dead: true, disposition: ErrStandbyRejected, clean: true},
		{name: "unacknowledged-resume-dead", dead: true, clean: true},
		{name: "unacknowledged-resume-live", fenced: true},
		{name: "unacknowledged-resume-unreadable-ledger", unreadable: true, fenced: true},
		{name: "helper-proof-but-wrong-birth", proof: true, dead: true, changed: true, fenced: true},
		{name: "helper-proof-but-cleanup-failed", proof: true, dead: true, failClean: true, fenced: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			f, d, i, tpl := standbyEngineFixture(t, "")
			standby := mustPrepareStandby(t, f, tpl)
			bin := t.TempDir()
			proof := ""
			if scenario.proof {
				proof = firecracker.ClaimRejectionProof
			}
			fcMust(t, os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\n[ \"$3\" = claim-resume ] || exit 2\nprintf '%s' \"$STANDBY_PROOF\"\nexit 1\n"), 0700))
			t.Setenv("PATH", bin)
			t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
			t.Setenv("STANDBY_PROOF", proof)
			adapter := fcDriverAdapter{&firecracker.Driver{Root: f.w.config.Home, Helper: filepath.Join(bin, "helper")}}
			if scenario.failClean {
				d.cleanError = errors.New("clean acknowledgement lost")
			}
			d.claim = func() error {
				d.mu.Lock()
				d.status.Alive = !scenario.dead
				if scenario.changed {
					d.status.Run.StartTicks++
				}
				d.mu.Unlock()
				if scenario.unreadable {
					fcMust(t, f.w.resources.readDB.Close())
				}
				return adapter.ClaimStandby(t.Context(), standby.NativeID, standby.Slot,
					firecracker.RunIdentity(d.birth), firecracker.ClaimConfiguration{})
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if scenario.early {
				cancel()
			}
			_, err := f.ProvisionStandby(ctx, i, core.Storage{}, standby, mustReserveStandby(t, f, standby, i.ID))
			var startup *StartupError
			if !errors.As(err, &startup) || startup.CleanupComplete() != scenario.clean || startup.NativeStarted() == scenario.early ||
				startup.IndeterminateCustody() != scenario.fenced || errors.Is(err, ErrStandbyRetirementRetry) ||
				errors.Is(err, ErrStandbyRejected) != (scenario.disposition == ErrStandbyRejected) ||
				errors.Is(err, ErrStandbyNotTransferred) != (scenario.disposition == ErrStandbyNotTransferred) {
				t.Fatalf("wrong proof or disposition: %+v, %v", startup, err)
			}
			if d.kills != 0 || !scenario.early && (d.stops != 0 || d.resumes != 1) || scenario.early && (d.stops != 1 || d.resumes != 0) {
				t.Fatalf("uncertain claim was stopped or replayed: %+v", d)
			}
			if scenario.clean {
				assertStandbyRetired(t, f, d, standby)
			} else {
				if !f.w.resources.NativeCustodyUnknown(i.ID) || f.resourceSID(standby.NativeID) != i.ID {
					t.Fatal("unproven helper custody was not fenced under the logical owner")
				}
				if _, err := f.reserveSlot("other", fcNetwork{Vsock: true, Index: standby.Slot}); err == nil {
					t.Fatal("released a fenced slot")
				}
				if _, statErr := os.Stat(f.vmDir(i.ID)); statErr != nil {
					t.Fatalf("discarded local custody on uncertainty: %v", statErr)
				}
			}
		})
	}
}

func TestProvisionStandbyAuthenticationFencesOnlyAnonymousBirth(t *testing.T) {
	f, d, i, tpl := standbyEngineFixture(t, "")
	standby := mustPrepareStandby(t, f, tpl)
	d.status.Run.StartTicks++
	_, err := f.ProvisionStandby(t.Context(), i, core.Storage{}, standby, mustReserveStandby(t, f, standby, i.ID))
	var startup *StartupError
	n := f.w.resources
	if !errors.As(err, &startup) || !startup.CleanupComplete() || startup.NativeStarted() || IsIndeterminateCustody(err) ||
		errors.Is(err, ErrStandbyRejected) || errors.Is(err, ErrStandbyNotTransferred) || errors.Is(err, ErrStandbyRetirementRetry) ||
		n.NativeCustodyUnknown(i.ID) || !n.NativeCustodyUnknown(standby.NativeID) || d.resumes+d.stops+d.cleans+d.kills != 0 {
		t.Fatalf("contradictory anonymous birth contaminated logical custody or authorized fallback: %+v %v", startup, err)
	}
	assertNativeState(t, n, "", nativeStandby)
}

func TestProvisionStandbyUnprovenTransferRetainsBothExclusions(t *testing.T) {
	f, d, i, tpl := standbyEngineFixture(t, "")
	standby := mustPrepareStandby(t, f, tpl)
	n := f.w.resources
	commit := func(tx *sql.Tx) error {
		fcMust(t, tx.Commit())
		fcMust(t, n.readDB.Close())
		return context.Canceled
	}
	_, err := f.provisionStandby(t.Context(), i, core.Storage{}, standby, mustReserveStandby(t, f, standby, i.ID), commit)
	var startup *StartupError
	if !errors.As(err, &startup) || startup.CleanupComplete() || !startup.NativeStarted() || !IsIndeterminateCustody(err) ||
		!errors.Is(err, errLedgerCommitUnproven) || errors.Is(err, ErrStandbyRetirementRetry) ||
		errors.Is(err, ErrStandbyRejected) || errors.Is(err, ErrStandbyNotTransferred) || d.resumes+d.stops+d.cleans+d.kills != 0 {
		t.Fatalf("ambiguous transfer inferred rollback from the stale index: %+v %v", startup, err)
	}
	n.mu.Lock()
	source, dest := n.claims[standby.NativeID], n.claims[i.ID]
	n.mu.Unlock()
	if source == nil || source != dest || !n.NativeCustodyUnknown(standby.NativeID) || !n.NativeCustodyUnknown(i.ID) {
		t.Fatal("ambiguous transfer released or failed to fence either exclusion")
	}
}

func TestProvisionStandbyRolledBackTransferRetriesAnonymousReproof(t *testing.T) {
	for _, fault := range []string{"status", "process"} {
		t.Run(fault, func(t *testing.T) {
			f, d, i, tpl := standbyEngineFixture(t, "")
			standby := mustPrepareStandby(t, f, tpl)
			commit := func(tx *sql.Tx) error {
				fcMust(t, tx.Rollback())
				if fault == "status" {
					d.statusError = func(string, firecracker.Status) error { return syscall.EMFILE }
				} else {
					d.proofReader.unreadable.Store(true)
				}
				return syscall.ENOSPC
			}
			_, err := f.provisionStandby(t.Context(), i, core.Storage{}, standby, mustReserveStandby(t, f, standby, i.ID), commit)
			var startup *StartupError
			if !errors.As(err, &startup) || !startup.CleanupComplete() || startup.NativeStarted() || IsIndeterminateCustody(err) ||
				!errors.Is(err, syscall.EMFILE) || !errors.Is(err, ErrStandbyRetirementRetry) ||
				errors.Is(err, ErrStandbyRejected) || errors.Is(err, ErrStandbyNotTransferred) || d.resumes != 0 {
				t.Fatalf("proven rollback lost retryable anonymous custody: %+v %v", startup, err)
			}
			assertStandbyRetirementPending(t, f, d, standby, nativeRetiring)
			d.statusError = nil
			d.proofReader.unreadable.Store(false)
			fcMust(t, f.RetireStandby(t.Context(), standby))
			assertStandbyRetired(t, f, d, standby)
		})
	}
}

func TestProvisionStandbyLostTransferACKUsesAuthoritativeOutcome(t *testing.T) {
	for _, committed := range []bool{true, false} {
		t.Run(map[bool]string{true: "committed", false: "rolled-back"}[committed], func(t *testing.T) {
			f, d, i, tpl := standbyEngineFixture(t, "")
			standby := mustPrepareStandby(t, f, tpl)
			lost := syscall.ENOSPC
			commit := func(tx *sql.Tx) error {
				if committed {
					fcMust(t, tx.Commit())
				} else {
					fcMust(t, tx.Rollback())
				}
				return lost
			}
			_, err := f.provisionStandby(t.Context(), i, core.Storage{}, standby, mustReserveStandby(t, f, standby, i.ID), commit)
			var startup *StartupError
			if !errors.Is(err, lost) || !errors.As(err, &startup) || !startup.CleanupComplete() || startup.NativeStarted() != committed ||
				startup.IndeterminateCustody() || errors.Is(err, ErrStandbyNotTransferred) == committed || errors.Is(err, ErrStandbyRejected) || d.resumes != 0 {
				t.Fatalf("transfer fault lost its authoritative disposition: %+v, %v", startup, err)
			}
			assertStandbyRetired(t, f, d, standby)
		})
	}
}

func TestProvisionStandbyInitFailureAfterResumeNeverReplays(t *testing.T) {
	f, d, i, tpl := standbyEngineFixture(t, "")
	f.w.client = &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/init" || d.resumes != 1 {
			t.Fatal("guest handshake did not follow the helper's resume")
		}
		return &http.Response{StatusCode: http.StatusConflict, Body: http.NoBody}, nil
	})}
	standby := mustPrepareStandby(t, f, tpl)
	_, err := f.ProvisionStandby(t.Context(), i, core.Storage{}, standby, mustReserveStandby(t, f, standby, i.ID))
	var startup *StartupError
	if !errors.As(err, &startup) || startup.StartupStage() != "envd initialization" || !startup.NativeStarted() ||
		!startup.CleanupComplete() || IsIndeterminateCustody(err) || errors.Is(err, ErrStandbyRejected) || errors.Is(err, ErrStandbyNotTransferred) ||
		d.resumes != 1 || d.stops != 1 || d.cleans != 1 || d.kills != 0 {
		t.Fatalf("post-resume /init error lost lifecycle disposition: %+v %v", startup, err)
	}
	assertStandbyRetired(t, f, d, standby)
}

func TestStandbyLookupAndCacheLifetime(t *testing.T) {
	store, err := templatebuild.OpenBaseStore(t.TempDir())
	fcMust(t, err)
	src := filepath.Join(t.TempDir(), "base")
	fcMust(t, os.WriteFile(src, []byte("base"), 0600))
	base, err := store.AcquireBase(t.Context(), src)
	fcMust(t, err)
	f, d, i, tpl := standbyEngineFixture(t, base.ID)
	f.BaseStore = store
	f.tplMu.Lock()
	entry := f.dynamicTemplates[tpl.id]
	entry.appManifest.Launch = &imagespec.RuntimePlan{Command: []string{"app"}, Readiness: &imagespec.Probe{Command: []string{"probe"}}}
	f.dynamicTemplates[tpl.id] = entry
	f.tplMu.Unlock()
	wantMeta := TemplateMetadata{ID: tpl.id, ManifestSHA256: tpl.identity,
		Manifest: fctemplate.Manifest{VCPUs: i.CPUCount, MemMiB: i.MemoryMB, DiskSizeMB: i.DiskSizeMB, Vsock: true}}
	assertLookup := func(want bool, id, digest string) {
		t.Helper()
		meta, got := f.StandbyTemplate(id, digest)
		if want != got || got && !reflect.DeepEqual(meta, wantMeta) {
			t.Fatalf("standby template lookup %t, want %t: %+v", got, want, meta)
		}
	}
	assertLookup(true, tpl.id, tpl.identity)
	assertLookup(false, "unknown", tpl.identity)
	assertLookup(false, tpl.id, strings.Repeat("0", 64))
	for _, backend := range []struct {
		mode firecracker.MemBackend
		want bool
	}{{firecracker.MemBackendUffd, false}, {firecracker.MemBackendHybrid, true}, {firecracker.MemBackendFile, true}} {
		f.uffd.envLookup = func() string { return string(backend.mode) }
		f.uffd.probe = func() error { return nil }
		assertLookup(backend.want, tpl.id, tpl.identity)
	}
	d.beforeClone = func() {
		// Withdraw the last alias before the VM origin is written. The pin
		// held from selection must bridge that gap during rootfs cloning.
		fcMust(t, f.UnregisterTemplate(tpl.id))
		assertLookup(false, tpl.id, tpl.identity)
		if _, err := os.Stat(tpl.cacheDir); err != nil {
			t.Fatalf("withdrawal reclaimed in-flight backing: %v", err)
		}
	}
	d.prepared = func(s fcSnapshot, _ string, _ fcNetwork) {
		path, err := store.Path(base.ID)
		fcMust(t, err)
		if !slices.Equal(s.ReadOnlyDrives, []string{path}) {
			t.Fatal("prepared VM did not attach its pinned shared drive")
		}
	}
	standby := mustPrepareStandby(t, f, tpl)
	origin, err := f.readVMOriginByNativeID(standby.NativeID)
	fcMust(t, err)
	if !origin.DetachedBacking || origin.BaseSnapshotID != filepath.Base(tpl.cacheDir) {
		t.Fatalf("no immutable backing edge: %+v", origin)
	}
	if _, err := os.Stat(tpl.cacheDir); err != nil {
		t.Fatalf("settled standby lost backing after startup pin release: %v", err)
	}
	if removed, err := store.GCUnreferencedBases(t.Context()); err != nil || len(removed) != 0 {
		t.Fatalf("prepared shared drive lost physical pin: %v, %v", removed, err)
	}
	// Withdrawal makes this request ineligible; retire the popped standby.
	if _, err := f.ProvisionStandby(t.Context(), i, core.Storage{}, standby, mustReserveStandby(t, f, standby, i.ID)); !errors.Is(err, ErrStandbyNotTransferred) {
		t.Fatalf("template withdrawal didn't produce clean pretransfer refusal: %v", err)
	}
	assertStandbyRetired(t, f, d, standby)
	if _, err := os.Stat(tpl.cacheDir); !os.IsNotExist(err) {
		t.Fatalf("last VM origin did not release the withdrawn template: %v", err)
	}
	if removed, err := store.GCUnreferencedBases(t.Context()); err != nil || !slices.Equal(removed, []string{base.ID}) {
		t.Fatalf("standby teardown did not release shared image: %v, %v", removed, err)
	}
}

func TestStandbyTemplateLookupDoesNotFollowNonlocalCachePaths(t *testing.T) {
	f, d, _, tpl := standbyEngineFixture(t, "")
	mem := filepath.Join(tpl.cacheDir, "snapshot.mem")
	other := filepath.Join(t.TempDir(), "snapshot.mem")
	fcMust(t, os.Rename(mem, other))
	if _, ok := f.StandbyTemplate(tpl.id, tpl.identity); ok {
		t.Fatal("admitted a missing local memory image")
	}
	fcMust(t, os.Symlink(other, mem))
	if _, ok := f.StandbyTemplate(tpl.id, tpl.identity); ok {
		t.Fatal("admitted a symlink in the pristine cache")
	}
	if _, err := f.PrepareStandby(t.Context(), testStandbyID, tpl.id, tpl.identity); !errors.Is(err, errStandbyTemplate) || d.fills != 0 {
		t.Fatalf("invalid local cache dispatched standby preparation: %v", err)
	}
	assertNativeState(t, f.w.resources, "", "")
}

func TestPrepareStandbyRevalidatesSameSizeCacheChanges(t *testing.T) {
	for _, name := range []string{"rootfs.ext4", "snapshot.mem", "snapshot.state"} {
		t.Run(name, func(t *testing.T) {
			f, d, _, tpl := standbyEngineFixture(t, "")
			fcMust(t, validateTemplateArtifacts(t.Context(), tpl.cacheDir, tpl.manifest))
			file, err := os.OpenFile(filepath.Join(tpl.cacheDir, name), os.O_WRONLY, 0)
			fcMust(t, err)
			_, err = file.WriteAt([]byte("xx"), 0)
			fcMust(t, errors.Join(err, file.Close()))
			if _, ok := f.StandbyTemplate(tpl.id, tpl.identity); !ok {
				t.Fatal("the availability lookup should still see matching file sizes")
			}
			standby, err := f.PrepareStandby(t.Context(), testStandbyID, tpl.id, tpl.identity)
			if standby != nil || err == nil || !strings.Contains(err.Error(), "SHA256 mismatch") || d.fills != 0 {
				t.Fatalf("same-size %s change reached preparation: %+v, %v", name, standby, err)
			}
			assertNativeState(t, f.w.resources, "", "")
			fcMust(t, f.proveNoVMResidue(testStandbyID))
		})
	}
}

func TestPrepareStandbyStatusReadFailureReleasesUnstartedReservation(t *testing.T) {
	for _, cause := range []error{syscall.EMFILE, context.Canceled} {
		t.Run(cause.Error(), func(t *testing.T) {
			f, d, _, tpl := standbyEngineFixture(t, "")
			d.statusError = func(string, firecracker.Status) error { return cause }
			vm, err := f.PrepareStandby(t.Context(), testStandbyID, tpl.id, tpl.identity)
			var startup *StartupError
			if vm != nil || !errors.Is(err, cause) || !errors.As(err, &startup) || startup.NativeStarted() ||
				!startup.CleanupComplete() || IsIndeterminateCustody(err) || f.w.resources.NativeCustodyUnknown(testStandbyID) || d.fills != 0 {
				t.Fatalf("read-only status failure retained the unstarted reservation: %+v, %v", startup, err)
			}
			assertNativeState(t, f.w.resources, "", "")
			fcMust(t, f.proveNoVMResidue(testStandbyID))
			d.statusError = nil
			standby := mustPrepareStandby(t, f, tpl)
			fcMust(t, f.RetireStandby(t.Context(), standby))
			assertStandbyRetired(t, f, d, standby)
		})
	}
}

func TestPrepareStandbyPreemptionPreservesDispatchedBirth(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		t.Run(map[bool]string{false: "preemption", true: "shutdown"}[shutdown], func(t *testing.T) {
			f, d, _, tpl := standbyEngineFixture(t, "")
			f.w.config.OperationTimeoutSeconds = 30
			operation, stop := context.WithTimeout(t.Context(), 15*time.Second)
			defer stop()
			type requestKey struct{}
			ctx, preempt := context.WithCancel(context.WithValue(operation, requestKey{}, 42))
			defer preempt()
			d.afterSpawn = func(preemptible, ack context.Context) error {
				if shutdown {
					stop()
				} else {
					preempt()
				}
				got, bounded := ack.Deadline()
				want, _ := operation.Deadline()
				if !errors.Is(preemptible.Err(), context.Canceled) || !bounded || !got.Equal(want) || ack.Err() != nil ||
					preemptible.Value(requestKey{}) != 42 {
					t.Errorf("dispatched ACK lost its operation bound or inherited preemption: %v", ack.Err())
					return errors.New("spawn ACK unavailable")
				}
				return nil
			}
			d.statusError = func(_ string, st firecracker.Status) error {
				if st.Alive {
					birth, found, err := f.w.resources.ResidentRunIdentity(t.Context(), testStandbyID, f.w.config.Home)
					if err != nil || !found || birth.PID != uint32(d.birth.PID) || birth.StartTicks != d.birth.StartTicks {
						t.Errorf("retirement ran before the returned birth was registered: %+v, %t, %v", birth, found, err)
					}
				}
				return nil
			}
			vm, err := f.PrepareStandby(ctx, testStandbyID, tpl.id, tpl.identity)
			var startup *StartupError
			if vm != nil || !errors.As(err, &startup) || !errors.Is(err, context.Canceled) || !startup.CleanupComplete() ||
				!startup.NativeStarted() || firecracker.SpawnACKLost(err) || IsIndeterminateCustody(err) ||
				d.fills != 1 || d.stops != 1 || d.cleans != 1 {
				t.Fatalf("preempted spawn failed to retire its exact birth: %+v %v", startup, err)
			}
			assertStandbyRetired(t, f, d, &Standby{NativeID: testStandbyID, Slot: f.maxSlots})
		})
	}
}

func TestStandbySpawnACKCapsUnboundedCaller(t *testing.T) {
	cfg := Config{OperationTimeoutSeconds: 3}
	ack, cancel := cfg.StandbySpawnACK(context.Background())
	defer cancel()
	if deadline, ok := ack.Deadline(); !ok || deadline.After(time.Now().Add(3*time.Second)) || ack.Err() != nil {
		t.Fatalf("unbounded spawn acknowledgement: %v, %v", deadline, ack.Err())
	}
}

func TestPrepareStandbyFinishRetryRetiresOnlyAfterSettlement(t *testing.T) {
	for _, preSpawn := range []bool{false, true} {
		t.Run(map[bool]string{false: "registered", true: "pre-spawn"}[preSpawn], func(t *testing.T) {
			f, d, i, tpl := standbyEngineFixture(t, "")
			n := f.w.resources
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var unlock func()
			if preSpawn {
				d.beforeClone = func() {
					_, err := n.db.Exec("PRAGMA busy_timeout=0")
					fcMust(t, err)
					unlock = runtimeCPULockLedger(t, n, "immediate")
					cancel()
				}
			} else {
				d.prepared = func(fcSnapshot, string, fcNetwork) {
					// The next commit is exact birth registration. Let it
					// succeed, then reject only the subsequent Finish write.
					interruptNativeLedgerAck(t, n, func(conn driver.Conn, tx driver.Tx) error {
						fcMust(t, tx.Commit())
						_, err := conn.(driver.ExecerContext).ExecContext(t.Context(), "PRAGMA busy_timeout=0", nil)
						fcMust(t, err)
						unlock = runtimeCPULockLedger(t, n, "immediate")
						return nil
					})
					cancel()
				}
			}
			standby, err := f.PrepareStandby(ctx, testStandbyID, tpl.id, tpl.identity)
			var startup *StartupError
			if standby == nil || preSpawn != (standby.Birth == (RunIdentity{})) ||
				!errors.As(err, &startup) || startup.CleanupComplete() || !startup.NativeStarted() || IsIndeterminateCustody(err) ||
				!errors.Is(err, ErrStandbyRetirementRetry) ||
				preSpawn && d.fills != 0 || !preSpawn && d.fills != 1 {
				t.Fatalf("failed Finish lost the retirement-only continuation: %+v %v", startup, err)
			}
			assertStandbyRetirementPending(t, f, d, standby, nativeFilling)
			if _, err := f.ProvisionStandby(t.Context(), i, core.Storage{}, standby, nil); err == nil || d.resumes != 0 {
				t.Fatalf("failed fill became activatable: %v", err)
			}
			if err := f.RetireStandby(t.Context(), standby); !errors.Is(err, ErrStandbyRetirementRetry) || IsIndeterminateCustody(err) ||
				d.resumes+d.stops+d.cleans+d.kills != 0 {
				t.Fatalf("retirement passed unsettled ledger exclusion: %v", err)
			}

			unlock()
			n.retryPendingLedgerSettlements()
			fcMust(t, f.RetireStandby(t.Context(), standby))
			if preSpawn && d.stops+d.cleans+d.kills != 0 || !preSpawn && (d.stops != 1 || d.cleans != 1 || d.kills != 0) {
				t.Fatal("settled continuation did not honor exact birth or proven pre-spawn absence")
			}
			assertStandbyRetired(t, f, d, standby)
		})
	}
}

func TestPrepareStandbyReadyFinishRetryRemainsRetirementOnly(t *testing.T) {
	f, d, i, tpl := standbyEngineFixture(t, "")
	n := f.w.resources
	var unlock func()
	d.prepared = func(fcSnapshot, string, fcNetwork) {
		// Lock out the writer after registration, without cancelling the fill.
		interruptNativeLedgerAck(t, n, func(conn driver.Conn, tx driver.Tx) error {
			fcMust(t, tx.Commit())
			_, err := conn.(driver.ExecerContext).ExecContext(t.Context(), "PRAGMA busy_timeout=0", nil)
			fcMust(t, err)
			unlock = runtimeCPULockLedger(t, n, "immediate")
			return nil
		})
	}
	standby, err := f.PrepareStandby(t.Context(), testStandbyID, tpl.id, tpl.identity)
	var startup *StartupError
	sqliteErr, sqlite := errors.AsType[sqlite3.Error](err)
	if standby == nil || standby.Birth.PID != uint32(d.birth.PID) || standby.Birth.StartTicks != d.birth.StartTicks ||
		!errors.As(err, &startup) || startup.CleanupComplete() || !startup.NativeStarted() || IsIndeterminateCustody(err) ||
		!errors.Is(err, ErrStandbyRetirementRetry) || !sqlite || sqliteErr.Code != sqlite3.ErrBusy {
		t.Fatalf("ready Finish lost its exact retirement-only continuation: %+v, %v", standby, err)
	}
	assertUnpublished := func() {
		t.Helper()
		n.mu.Lock()
		_, ready := n.readyStandbys[standby.NativeID]
		_, evictable := n.evictableStandbys[standby.NativeID]
		n.mu.Unlock()
		if ready || evictable || n.PublishStandby(standby.NativeID, standby.Geometry) {
			t.Fatal("failed readiness was published")
		}
	}
	assertUnpublished()
	if err := f.RetireStandby(t.Context(), standby); !errors.Is(err, ErrStandbyRetirementRetry) || IsIndeterminateCustody(err) {
		t.Fatalf("retirement did not wait for Finish settlement: %v", err)
	}
	assertStandbyRetirementPending(t, f, d, standby, nativeFilling)

	unlock()
	n.retryPendingLedgerSettlements()
	assertUnpublished()
	if claim, err := f.ClaimStandby(t.Context(), standby.NativeID, i.ID, standby.Geometry, standby.Birth); claim != nil || !errors.Is(err, errNativeBinding) {
		t.Fatalf("failed readiness became directly claimable after retry: %v", err)
	}
	if _, err := f.ProvisionStandby(t.Context(), i, core.Storage{}, standby, nil); err == nil || d.resumes != 0 {
		t.Fatalf("retirement-only standby became activatable after retry: %v", err)
	}
	fcMust(t, f.RetireStandby(t.Context(), standby))
	if d.stops != 1 || d.cleans != 1 || d.kills != 0 {
		t.Fatal("retry did not retire the exact registered birth")
	}
	assertStandbyRetired(t, f, d, standby)
}

func TestPrepareStandbyReturnsRegisteredBirthForRetirementReproof(t *testing.T) {
	f, d, i, tpl := standbyEngineFixture(t, "")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d.prepared = func(fcSnapshot, string, fcNetwork) {
		d.statusError = func(string, firecracker.Status) error { return syscall.EMFILE }
		cancel()
	}
	standby, err := f.PrepareStandby(ctx, testStandbyID, tpl.id, tpl.identity)
	var startup *StartupError
	if standby == nil || !errors.Is(err, ErrStandbyRetirementRetry) || !errors.Is(err, syscall.EMFILE) || IsIndeterminateCustody(err) ||
		!errors.As(err, &startup) || startup.CleanupComplete() || !startup.NativeStarted() {
		t.Fatalf("failed preparation lost the exact registered standby: %+v, %v", standby, err)
	}
	assertStandbyRetirementPending(t, f, d, standby, nativeFilling)
	if _, err := f.ProvisionStandby(t.Context(), i, core.Storage{}, standby, nil); err == nil || d.resumes != 0 {
		t.Fatalf("retirement-only standby became activatable: %v", err)
	}
	d.statusError = nil
	fcMust(t, f.RetireStandby(t.Context(), standby))
	assertStandbyRetired(t, f, d, standby)
}

func assertStandbyRetirementPending(t *testing.T, f *Firecracker, d *fcStandbyTestDriver, standby *Standby, state string) {
	t.Helper()
	n := f.w.resources
	assertNativeState(t, n, "", state)
	birth, found, err := n.ResidentRunIdentity(t.Context(), standby.NativeID, f.w.config.Home)
	fcMust(t, err)
	f.netMu.RLock()
	retiring, slot, owner := f.retiringNet[standby.NativeID], f.netByID[standby.NativeID], f.netUsed[standby.Slot]
	f.netMu.RUnlock()
	if !found || birth != standby.Birth || retiring != 0 || slot != standby.Slot || owner != standby.NativeID ||
		n.NativeCustodyUnknown(standby.NativeID) || d.stops+d.cleans+d.kills != 0 {
		t.Fatalf("retry lost custody, leaked retirement state, or performed teardown: birth=%+v retiring=%d slot=%d owner=%q", birth, retiring, slot, owner)
	}
}

func TestRetireStandbyRetriesPreEffectFailures(t *testing.T) {
	for _, fault := range []string{"status", "process-read", "cancellation", "sqlite-busy"} {
		t.Run(fault, func(t *testing.T) {
			f, d, _, tpl := standbyEngineFixture(t, "")
			standby := mustPrepareStandby(t, f, tpl)
			ctx := t.Context()
			var cause error
			var unlock func()
			switch fault {
			case "status":
				cause = syscall.EMFILE
				d.statusError = func(string, firecracker.Status) error { return cause }
			case "process-read":
				cause = syscall.EMFILE
				d.proofReader.unreadable.Store(true)
			case "cancellation":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				cause = context.Canceled
			case "sqlite-busy":
				_, err := f.w.resources.db.Exec("PRAGMA busy_timeout=0")
				fcMust(t, err)
				unlock = runtimeCPULockLedger(t, f.w.resources, "immediate")
			}
			err := f.RetireStandby(ctx, standby)
			if unlock != nil {
				unlock()
			}
			if !errors.Is(err, ErrStandbyRetirementRetry) || IsIndeterminateCustody(err) ||
				cause != nil && !errors.Is(err, cause) {
				t.Fatalf("pre-effect failure did not return an anonymous retry: %v", err)
			}
			assertStandbyRetirementPending(t, f, d, standby, nativeStandby)
			d.statusError = nil
			d.proofReader.unreadable.Store(false)
			take, err := f.ClaimStandby(t.Context(), standby.NativeID, testLogicalSID, standby.Geometry, standby.Birth)
			if take != nil || !errors.Is(err, errNativeBinding) {
				t.Fatalf("direct takeover succeeded or failed for the wrong reason after retirement retry: %v", err)
			}
			fcMust(t, f.RetireStandby(t.Context(), standby))
			assertStandbyRetired(t, f, d, standby)
		})
	}
}

func TestRetireStandbyReproofRequiresConclusiveLedgerDisposition(t *testing.T) {
	for _, outcome := range []string{"rollback", "commit", "unreadable"} {
		t.Run(outcome, func(t *testing.T) {
			f, d, _, tpl := standbyEngineFixture(t, "")
			standby := mustPrepareStandby(t, f, tpl)
			n := f.w.resources
			interruptNativeLedgerAck(t, n, func(_ driver.Conn, tx driver.Tx) error {
				if outcome == "rollback" {
					fcMust(t, tx.Rollback())
				} else {
					fcMust(t, tx.Commit())
				}
				if outcome == "unreadable" {
					fcMust(t, n.readDB.Close())
				}
				return sql.ErrTxDone
			})
			err := f.RetireStandby(t.Context(), standby)
			if outcome == "unreadable" {
				if !errors.Is(err, errLedgerCommitUnproven) || errors.Is(err, ErrStandbyRetirementRetry) ||
					!IsIndeterminateCustody(err) || !n.NativeCustodyUnknown(standby.NativeID) || d.stops+d.cleans+d.kills != 0 {
					t.Fatalf("ambiguous retirement write was replayable: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrStandbyRetirementRetry) || !errors.Is(err, sql.ErrTxDone) || IsIndeterminateCustody(err) {
				t.Fatalf("conclusive retirement disposition did not permit reproof: %v", err)
			}
			state := nativeStandby
			if outcome == "commit" {
				state = nativeRetiring
			}
			assertStandbyRetirementPending(t, f, d, standby, state)
			fcMust(t, f.RetireStandby(t.Context(), standby))
			assertStandbyRetired(t, f, d, standby)
		})
	}
}

func TestProvisionStandbyAuthenticationCleanupKeepsAnonymousRetry(t *testing.T) {
	f, d, i, tpl := standbyEngineFixture(t, "")
	standby := mustPrepareStandby(t, f, tpl)
	d.statusError = func(string, firecracker.Status) error { return syscall.EMFILE }
	_, err := f.ProvisionStandby(t.Context(), i, core.Storage{}, standby, mustReserveStandby(t, f, standby, i.ID))
	var startup *StartupError
	if !errors.As(err, &startup) || !startup.CleanupComplete() || startup.NativeStarted() || IsIndeterminateCustody(err) ||
		!errors.Is(err, ErrStandbyRetirementRetry) || !errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, ErrStandbyRejected) || errors.Is(err, ErrStandbyNotTransferred) || d.resumes != 0 {
		t.Fatalf("authentication failure did not preserve anonymous-only retry: %+v, %v", startup, err)
	}
	assertStandbyRetirementPending(t, f, d, standby, nativeStandby)
	// Reproof must see a newly contradictory birth rather than acting on the
	// descriptor or reusing a previous authorization.
	d.statusError = nil
	d.status.Run.StartTicks++
	err = f.RetireStandby(t.Context(), standby)
	if !IsIndeterminateCustody(err) || errors.Is(err, ErrStandbyRetirementRetry) ||
		!f.w.resources.NativeCustodyUnknown(standby.NativeID) || d.stops+d.cleans+d.kills != 0 {
		t.Fatalf("retry dispatched despite changed native birth: %v", err)
	}
}

type standbyProcessProofReader struct {
	*diskNumericReader
	actual, unreadable atomic.Bool
}

func (r *standbyProcessProofReader) validate(id RunIdentity, executable string) (executableIdentity, error) {
	if r.unreadable.Load() {
		return executableIdentity{}, syscall.EMFILE
	}
	if r.actual.Load() {
		return (&linuxResourceReader{}).validate(id, executable)
	}
	return r.diskNumericReader.validate(id, executable)
}

func TestRetireStandbyFencesContradictoryRegisteredProcess(t *testing.T) {
	for _, fault := range []string{"proc", "registered-executable"} {
		t.Run(fault, func(t *testing.T) {
			f, d, _, tpl := standbyEngineFixture(t, "")
			standby := mustPrepareStandby(t, f, tpl)
			n := f.w.resources
			switch fault {
			case "proc":
				// The fixture PID exists with different start ticks even
				// though the helper reply still matches the durable birth.
				d.proofReader.actual.Store(true)
			case "registered-executable":
				_, err := n.db.Exec("UPDATE resident SET exe_ino=exe_ino+1 WHERE sid=?", standby.NativeID)
				fcMust(t, err)
			}
			err := f.RetireStandby(t.Context(), standby)
			if !IsIndeterminateCustody(err) || errors.Is(err, ErrStandbyRetirementRetry) ||
				!n.NativeCustodyUnknown(standby.NativeID) || d.stops+d.cleans+d.kills != 0 {
				t.Fatalf("contradictory registered process reached native teardown: %v", err)
			}
			assertNativeState(t, n, "", nativeStandby)
		})
	}
}

func TestRetireStandbyFencesContradictoryCgroupReceipt(t *testing.T) {
	n := custodyTestAuthority(t, Guaranteed)
	n.reader = custodyRegistrationReader{numericReader()}
	home := t.TempDir()
	c, group, _ := runtimeCPURetirementClaimForSID(t, n, testStandbyID)
	fcBindRuntimeCPUFencedHome(t, c, &group.receipt, home, firecracker.RunIdentity{})
	c.runtimeCPUOperation, c.nativeIntent, c.startAttempted = group.receipt.Spec.OperationID, true, true
	fcMust(t, c.Register(testStandbyBirth, "/pinned/native"))
	fcMust(t, c.Finish(true, true))
	o := nativeOwner{NativeID: testStandbyID, State: nativeStandby, Home: home, PoolUUID: n.identity, VCPUs: 1}
	fcMust(t, singleTransaction(t.Context(), n.db, func(tx *sql.Tx) error { return changeNative(tx, nativeOwner{}, o) }, nil))
	fcMust(t, n.loadNativeBindings(t.Context()))
	f, original := nativeTestEngine(t, n, home)
	d := &fcStandbyTestDriver{status: original.status}
	f.driver = d
	standby := &Standby{NativeID: testStandbyID, Slot: d.status.Slot, Birth: testStandbyBirth, Geometry: StandbyGeometry{VCPUs: 1}}
	receipt := group.Receipt()
	receipt.Child.Inode++
	encoded, err := runtimeCPUEncodeReceipt(receipt)
	fcMust(t, err)
	_, err = n.db.Exec("UPDATE runtime_cpu_run SET receipt=? WHERE sid=?", encoded, standby.NativeID)
	fcMust(t, err)
	err = f.RetireStandby(t.Context(), standby)
	if !IsIndeterminateCustody(err) || errors.Is(err, ErrStandbyRetirementRetry) ||
		!n.NativeCustodyUnknown(standby.NativeID) || d.stops+d.cleans+d.kills != 0 {
		t.Fatalf("wrong pinned cgroup authorized slot-directed teardown: %v", err)
	}
	assertNativeState(t, n, "", nativeStandby)
}

func TestRetireStandbyFencesStatusFailureAfterStop(t *testing.T) {
	f, d, _, tpl := standbyEngineFixture(t, "")
	standby := mustPrepareStandby(t, f, tpl)
	d.statusError = func(_ string, st firecracker.Status) error {
		if !st.Alive {
			return syscall.EMFILE
		}
		return nil
	}
	err := f.RetireStandby(t.Context(), standby)
	if !IsIndeterminateCustody(err) || !errors.Is(err, syscall.EMFILE) || errors.Is(err, ErrStandbyRetirementRetry) ||
		!f.w.resources.NativeCustodyUnknown(standby.NativeID) || d.stops != 1 || d.cleans+d.kills != 0 {
		t.Fatalf("post-dispatch failure was treated like a read-only refusal: %v", err)
	}
	assertNativeState(t, f.w.resources, "", nativeRetiring)
}

func TestPrepareStandbySlotExhaustionDoesNotReclaim(t *testing.T) {
	f, d, _, tpl := standbyEngineFixture(t, "")
	f.maxSlots = 1
	_, err := f.reserveSlot("occupied", fcNetwork{Vsock: true})
	fcMust(t, err)
	f.reclaimSlot = func(context.Context) bool { t.Fatal("anonymous use invoked the foreground reclaimer"); return false }
	standby, err := f.PrepareStandby(t.Context(), testStandbyID, tpl.id, tpl.identity)
	var startup *StartupError
	if standby != nil || !errors.Is(err, ErrFirecrackerSlotsExhausted) || !errors.As(err, &startup) || !startup.CleanupComplete() || d.fills != 0 {
		t.Fatalf("anonymous exhaustion is not a clean slot refusal: %+v, %v", standby, err)
	}
	if _, err := f.reserveSlot("specific", fcNetwork{Vsock: true, Index: 1}); err == nil || errors.Is(err, ErrFirecrackerSlotsExhausted) {
		t.Fatalf("fixed-slot refusal treated as global exhaustion: %v", err)
	}
	assertNativeState(t, f.w.resources, "", "")
}

func TestPrepareStandbySettlesProvenBirthAfterFailedLoad(t *testing.T) {
	f, d, _, tpl := standbyEngineFixture(t, "")
	d.prepareError = errors.New("paused load failed after spawn")
	standby, err := f.PrepareStandby(t.Context(), testStandbyID, tpl.id, tpl.identity)
	var startup *StartupError
	if standby != nil || !errors.As(err, &startup) || !startup.CleanupComplete() || !startup.NativeStarted() || IsIndeterminateCustody(err) ||
		d.kills != 0 || d.stops != 1 || d.cleans != 1 {
		t.Fatalf("exact spawn receipt from failed load did not retire: %+v %v", startup, err)
	}
	assertStandbyRetired(t, f, d, &Standby{NativeID: testStandbyID, Slot: f.maxSlots})
}

func TestPrepareStandbyFencesUnprovenFailure(t *testing.T) {
	for _, noBirth := range []bool{true, false} {
		t.Run(map[bool]string{true: "unacknowledged-birth", false: "cleanup-failed"}[noBirth], func(t *testing.T) {
			f, d, _, tpl := standbyEngineFixture(t, "")
			d.prepareError = errors.New("preparation acknowledgement lost")
			d.prepareWithoutBirth = noBirth
			if !noBirth {
				d.cleanError = errors.New("could not clean prepared run")
			}
			standby, err := f.PrepareStandby(t.Context(), testStandbyID, tpl.id, tpl.identity)
			var startup *StartupError
			if standby != nil || !errors.As(err, &startup) || startup.CleanupComplete() || !startup.NativeStarted() || !startup.IndeterminateCustody() ||
				!f.w.resources.NativeCustodyUnknown(testStandbyID) || d.kills != 0 || noBirth && (d.stops != 0 || d.cleans != 0) || !noBirth && (d.stops != 1 || d.cleans != 1) {
				t.Fatalf("failed preparation was not fenced: %+v %v", startup, err)
			}
			if _, err := os.Stat(f.vmDirByNativeID(testStandbyID)); err != nil {
				t.Fatalf("unproven failed preparation released VM files: %v", err)
			}
		})
	}
}
