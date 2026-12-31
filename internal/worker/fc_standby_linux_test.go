//go:build linux

package worker

import (
	"bytes"
	"context"
	"database/sql"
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
	"syscall"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type fcStandbyTestDriver struct {
	fcAbsentDriver
	mu                            sync.Mutex
	status                        firecracker.Status
	birth                         fcRun
	fills, resumes, stops, cleans int
	claimConfig                   firecracker.ClaimConfiguration
	prepareError, cleanError      error
	prepareWithoutBirth           bool
	beforeClone                   func()
	claim                         func() error
	prepared                      func(fcSnapshot, string, fcNetwork)
}

func (d *fcStandbyTestDriver) Status(_ context.Context, id string) (firecracker.Status, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if id != testStandbyID {
		return firecracker.Status{}, nil
	}
	return d.status, nil
}

func (d *fcStandbyTestDriver) PrepareStandby(_ context.Context, id string, snapshot fcSnapshot, disk string, network fcNetwork, _ RuntimeCPUPlacement) (fcRun, error) {
	if id != testStandbyID || !network.Vsock || network.Namespace != "" || network.Index == 0 || snapshot.Vsock == nil ||
		snapshot.SharedFSSock != "" || len(snapshot.VolumePaths) != 0 || snapshot.Rewind {
		return fcRun{}, errors.New("invalid standby spawn")
	}
	if d.prepared != nil {
		d.prepared(snapshot, disk, network)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.fills++
	d.status = firecracker.Status{Run: firecracker.RunIdentity(d.birth), Slot: network.Index, Alive: true, AirGapped: true}
	if d.prepareWithoutBirth {
		return fcRun{}, d.prepareError
	}
	return d.birth, d.prepareError
}

func (d *fcStandbyTestDriver) ClaimStandby(_ context.Context, id string, slot int, run firecracker.RunIdentity, config firecracker.ClaimConfiguration) error {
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
	home := t.TempDir()
	n, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "resources"), testDiskConfig(home), testDiskFrame(), Guaranteed)
	for _, dir := range []string{"networks", "vms", "snapshots"} {
		fcMust(t, os.Mkdir(filepath.Join(home, dir), 0700))
	}
	pid := os.Getpid()
	ticks, err := readProcessStartTicks(uint32(pid))
	fcMust(t, err)
	// Use a fixture birth that is provably not the current host process. The
	// numeric proc reader validates it for the production ledger, while the
	// low-level process check won't mistake the test runner for a live VMM.
	d := &fcStandbyTestDriver{birth: fcRun{PID: pid, StartTicks: ticks + 1}}
	f := &Firecracker{w: &Worker{resources: n, config: Config{Home: home, Firecracker: "/pinned/native", OperationTimeoutSeconds: 3}}, driver: d, maxSlots: 8}
	f.uffd.envLookup = func() string { return string(firecracker.MemBackendFile) }
	f.w.usesVsock = f.usesVsock
	f.w.guestAddr = f.directPeerEndpoint
	hash := strings.Repeat("a", 64)
	m := fctemplate.Manifest{
		Schema: fctemplate.Schema, VCPUs: 1, MemMiB: 128, DiskSizeMB: 8, RootfsBytes: 8 << 20, DrivePath: firecracker.JailDisk,
		Vsock: true, VolumeSlots: 1, BaseImageSHA256: base,
		FirecrackerSHA256: hash, KernelSHA256: hash, EnvdSHA256: hash, RootfsSHA256: hash,
		SnapshotMemBytes: 2, SnapshotStateBytes: 2, SnapshotMemSHA256: hash, SnapshotStateSHA256: hash,
		Bootstrap: fctemplate.BootstrapCapabilities{GuestNetwork: "native-v1", ProcessEnvMode: "explicit-v1", InitReady: "init-ready-v1", EnvdVersion: "1.0.0"},
	}
	identity, err := m.Identity()
	fcMust(t, err)
	tpl := fcValidatedTemplate{id: "template", identity: identity, manifest: m, cacheDir: f.templateBundleDir(identity)}
	fcMust(t, os.Mkdir(tpl.cacheDir, 0700))
	makeExt4File(t, filepath.Join(tpl.cacheDir, "rootfs.ext4"), m.RootfsBytes, 512)
	fcMust(t, os.WriteFile(filepath.Join(tpl.cacheDir, "snapshot.mem"), []byte("mm"), 0600))
	fcMust(t, os.WriteFile(filepath.Join(tpl.cacheDir, "snapshot.state"), []byte("st"), 0600))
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
			var request struct{ Tag string }
			fcMust(t, json.Unmarshal(data[5:], &request))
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
	result, err := f.ProvisionStandby(ctx, i, core.Storage{}, standby)
	fcMust(t, err)
	if result.EnvdVersion != tpl.manifest.Bootstrap.EnvdVersion || !slices.Equal(steps, []string{"init", applicationTag, "inventory", "platform-readiness", "inventory"}) ||
		!reflect.DeepEqual(d.claimConfig.DriveRateLimit, drive) || d.fills != 1 || d.resumes != 1 || d.stops != 0 || d.cleans != 0 {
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

func TestProvisionStandbyFallbackRequiresProofAndSettlement(t *testing.T) {
	for _, scenario := range []struct {
		name                                               string
		proof, dead, changed, failClean, unreadable, early bool
		fallback                                           error
		clean, fenced                                      bool
	}{
		{name: "pretransfer-cancel", early: true, fallback: ErrStandbyNotTransferred, clean: true},
		{name: "helper-rejection", proof: true, dead: true, fallback: ErrStandbyRejected, clean: true},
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
			_, err := f.ProvisionStandby(ctx, i, core.Storage{}, standby)
			var startup *StartupError
			if !errors.As(err, &startup) || startup.CleanupComplete() != scenario.clean || startup.NativeStarted() == scenario.early ||
				startup.IndeterminateCustody() != scenario.fenced || errors.Is(err, ErrStandbyRejected) != (scenario.fallback == ErrStandbyRejected) ||
				errors.Is(err, ErrStandbyNotTransferred) != (scenario.fallback == ErrStandbyNotTransferred) {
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

func TestProvisionStandbyLostTransferACKUsesAuthoritativeOutcome(t *testing.T) {
	for _, committed := range []bool{true, false} {
		t.Run(map[bool]string{true: "committed", false: "rolled-back"}[committed], func(t *testing.T) {
			f, d, i, tpl := standbyEngineFixture(t, "")
			standby := mustPrepareStandby(t, f, tpl)
			lost := syscall.ENOSPC
			transfer := func(ctx context.Context, source, dest string, geometry StandbyGeometry, birth RunIdentity) (*TakeoverClaim, error) {
				return f.claimStandby(ctx, source, dest, geometry, birth, func(tx *sql.Tx) error {
					if committed {
						fcMust(t, tx.Commit())
					} else {
						fcMust(t, tx.Rollback())
					}
					return lost
				})
			}
			_, err := f.provisionStandby(t.Context(), i, core.Storage{}, standby, transfer)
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
	_, err := f.ProvisionStandby(t.Context(), i, core.Storage{}, standby)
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
	assertLookup := func(want bool, id, digest string) {
		t.Helper()
		meta, got := f.StandbyTemplate(id, digest)
		if want != got || got && (meta.ManifestSHA256 != tpl.identity || meta.Profile.DiskSizeMB != i.DiskSizeMB) {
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
	// Withdrawal makes this request ineligible but still requires full
	// anonymous retirement before the worker can authorize cold launch.
	if _, err := f.ProvisionStandby(t.Context(), i, core.Storage{}, standby); !errors.Is(err, ErrStandbyNotTransferred) {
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

func TestPrepareStandbySettlesProvenBirthBeforeRegistration(t *testing.T) {
	f, d, _, tpl := standbyEngineFixture(t, "")
	d.prepareError = errors.New("paused load failed after spawn")
	standby, err := f.PrepareStandby(t.Context(), testStandbyID, tpl.id, tpl.identity)
	var startup *StartupError
	if standby != nil || !errors.As(err, &startup) || !startup.CleanupComplete() || !startup.NativeStarted() || IsIndeterminateCustody(err) ||
		d.kills != 0 || d.stops != 1 || d.cleans != 1 {
		t.Fatalf("exact pre-registration run did not retire: %+v %v", startup, err)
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
