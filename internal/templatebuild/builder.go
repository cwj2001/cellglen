package templatebuild

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/oci"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// Builder produces a complete template in the build workspace. It must honor
// cancellation and finish any calls to logf before returning.
type Builder interface {
	Build(ctx context.Context, req BuildRequest, logf func(string)) (BuildArtifact, error)
}

// FirecrackerBuilder runs fctemplate builds with exclusive use of a configured
// Firecracker slot per build. Configure it through NewManager.
type FirecrackerBuilder struct {
	config     FirecrackerBuildConfig
	ociClient  *oci.Client
	slots      chan int
	baseStore  *BaseStore
	driver     buildVMDriver
	home       string
	cgroupRoot string

	quarantined chan struct{}
	quarantine  sync.Once
}

var errBuilderSlotCleanup = errors.New("Firecracker builder unavailable after slot cleanup failure")

// OCINative reports whether the configured builder uses OCI for pure image specs.
func (fc FirecrackerBuildConfig) OCINative() bool {
	return fc.ContainerRuntime == "" || fc.ContainerRuntime == "oci"
}

func (fc FirecrackerBuildConfig) builderProfile() BuilderProfile {
	return BuilderProfile{
		Arch: runtime.GOARCH, OCINative: fc.OCINative(),
		VolumeSlots: fc.VolumeSlots, Balloon: fc.Balloon != nil, Vsock: fc.Vsock,
	}
}

func builderSlots(cfg FirecrackerBuildConfig, slots int) (FirecrackerBuildConfig, error) {
	if cfg.autoSlots {
		cfg.SlotMin, cfg.SlotMax = max(1, slots-(cfg.SlotMax-cfg.SlotMin)), slots
	}
	if cfg.SlotMax > slots || cfg.SlotMin < 1 || cfg.SlotMin > cfg.SlotMax {
		return cfg, errors.New("template build slot range outside Firecracker jail")
	}
	return cfg, nil
}

// LoadBuilderJailConfig reads the operator-owned jail. Controller startup tests
// can substitute an unprivileged fixture before constructing the manager.
var LoadBuilderJailConfig = firecracker.LoadJailConfig

type buildVMDriver interface {
	ListEntries(context.Context) ([]firecracker.ListEntry, error)
	KillSlot(context.Context, string, int) error
}

func newFirecrackerBuilder(cfg FirecrackerBuildConfig) (*FirecrackerBuilder, error) {
	jail, err := LoadBuilderJailConfig(firecracker.JailConfigPath)
	if err != nil {
		return nil, err
	}
	if jail.NodeUID != os.Getuid() {
		return nil, errors.New("builder must run as configured nodeUID")
	}
	driver := &firecracker.Driver{Root: jail.Home, Helper: cfg.Helper}
	return newFirecrackerBuilderInJail(cfg, jail, driver)
}

func newFirecrackerBuilderInJail(cfg FirecrackerBuildConfig, jail firecracker.JailConfig, driver buildVMDriver) (*FirecrackerBuilder, error) {
	cfg, err := builderSlots(cfg, jail.Slots)
	if err != nil {
		return nil, err
	}
	b := &FirecrackerBuilder{
		config: cfg, slots: make(chan int, cfg.SlotMax-cfg.SlotMin+1), driver: driver,
		home: jail.Home, cgroupRoot: jail.CgroupRoot, quarantined: make(chan struct{}),
	}
	// A controller may have no local execution node to recover its build
	// slots. Finish recovery before making any slot available to Build.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	entries, err := driver.ListEntries(ctx)
	if err != nil {
		return nil, fmt.Errorf("list Firecracker builder VMs: %w", err)
	}
	for _, entry := range entries {
		if entry.Slot < cfg.SlotMin || entry.Slot > cfg.SlotMax || !fctemplate.IsBuilderVMID(entry.ID) {
			continue
		}
		if err := b.reapBuildVM(ctx, entry); err != nil {
			return nil, fmt.Errorf("reap Firecracker builder %s in slot %d: %w", entry.ID, entry.Slot, err)
		}
	}
	if cfg.BaseStoreDir != "" {
		b.baseStore, err = OpenBaseStore(cfg.BaseStoreDir)
		if err != nil {
			return nil, fmt.Errorf("open Firecracker base store: %w", err)
		}
	}
	if cfg.OCINative() {
		options, err := cfg.OCI.ToOCIOptions()
		if err != nil {
			return nil, err
		}
		b.ociClient, err = oci.NewClient(options)
		if err != nil {
			return nil, fmt.Errorf("configure Firecracker builder OCI registry: %w", err)
		}
	}
	for slot := cfg.SlotMin; slot <= cfg.SlotMax; slot++ {
		b.slots <- slot
	}
	return b, nil
}

// Close releases idle registry connections after the owner has joined its builds.
func (b *FirecrackerBuilder) Close() error {
	if b.ociClient != nil {
		return b.ociClient.Close()
	}
	return nil
}

func (b *FirecrackerBuilder) reapBuildVM(ctx context.Context, entry firecracker.ListEntry) error {
	// Match ReserveBuildSlot in fctemplate.Build. A standalone builder may
	// still own this byte; keep it leased through network and capture cleanup.
	lease, err := os.OpenFile(filepath.Join(b.home, "networks.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lease.Close()
	if acquired, err := firecracker.TryNetworkSlot(lease, entry.Slot); err != nil || !acquired {
		return err
	}
	if err := b.driver.KillSlot(ctx, entry.ID, entry.Slot); err != nil {
		return err
	}
	if b.config.Helper != "" {
		if err := downBuildNetwork(ctx, b.config.Helper, entry); err != nil {
			return err
		}
	}
	if err := fctemplate.RetireBuildCgroup(b.cgroupRoot, entry.ID); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(b.home, "snapshots", entry.ID))
}

func downBuildNetwork(ctx context.Context, helper string, entry firecracker.ListEntry) error {
	// A live builder may have finished between list and lease acquisition.
	// Like the worker, don't request net-down after helper custody is gone.
	args := []string{"--id", entry.ID, "--slot", strconv.Itoa(entry.Slot)}
	var out bytes.Buffer
	if err := firecracker.RunNetworkHelper(ctx, helper, "status", nil, &out, nil, args...); err != nil {
		return fmt.Errorf("check network status: %w", err)
	}
	var status firecracker.Status
	if json.Unmarshal(out.Bytes(), &status) != nil || status.Slot != 0 && status.Slot != entry.Slot {
		return errors.New("invalid helper slot status")
	}
	if status.Slot != 0 {
		if err := firecracker.RunNetworkHelper(ctx, helper, "net-down", nil, nil, nil, args...); err != nil {
			return fmt.Errorf("tear down network: %w", err)
		}
	}
	return nil
}

func (b *FirecrackerBuilder) Build(ctx context.Context, req BuildRequest, logf func(string)) (BuildArtifact, error) {
	return b.build(ctx, req, buildBaseHolder(req.Spec.TemplateID, req.BuildID), newBuildArgRedactor(req.Spec.BuildArgs), logf)
}

func (b *FirecrackerBuilder) build(ctx context.Context, req BuildRequest, holder string, redact *buildArgRedactor, logf func(string)) (BuildArtifact, error) {
	cfg := b.config
	o, err := buildOptions(req, cfg, b.ociClient)
	if err != nil {
		return BuildArtifact{}, err
	}
	var slot int
	select {
	case slot = <-b.slots:
		defer func() { b.slots <- slot }()
	case <-ctx.Done():
		return BuildArtifact{}, ctx.Err()
	case <-b.quarantined:
		return BuildArtifact{}, errBuilderSlotCleanup
	}
	select {
	case <-b.quarantined:
		return BuildArtifact{}, errBuilderSlotCleanup
	default:
	}
	if err := ctx.Err(); err != nil {
		return BuildArtifact{}, err
	}
	stdout, stderr := lineWriter{logf: logf, redact: redact}, lineWriter{logf: logf, redact: redact}
	defer stdout.flush()
	defer stderr.flush()
	o.Helper, o.Envd, o.Source = cfg.Helper, cfg.Envd, cfg.Source
	o.Slot, o.Group = slot, cfg.Group
	o.VolumeSlots, o.Balloon, o.Vsock = cfg.VolumeSlots, cfg.Balloon, cfg.Vsock
	o.Stdout, o.Stderr = &stdout, &stderr
	return b.withBaseImage(ctx, holder, func(path string) (BuildArtifact, error) {
		o.BaseImageDiskPath = path
		if err := fctemplate.Build(ctx, o); err != nil {
			// Build joins its own VM/network cleanup before returning. Reap
			// any residue still in this slot before making it available again.
			if reapErr := b.reapSlot(slot); reapErr != nil {
				// Never re-admit work to a builder whose slot could still
				// own a VM. A restart checks/reaps slots before admission.
				b.quarantine.Do(func() { close(b.quarantined) })
				return BuildArtifact{}, errors.Join(err, errBuilderSlotCleanup, reapErr)
			}
			return BuildArtifact{}, err
		}
		m, err := fctemplate.Read(req.OutDir)
		if err != nil {
			return BuildArtifact{}, err
		}
		if err := m.ValidateArtifactsContext(ctx, req.OutDir); err != nil {
			return BuildArtifact{}, err
		}
		return BuildArtifact{Dir: req.OutDir, Manifest: m}, nil
	})
}

func (b *FirecrackerBuilder) reapSlot(slot int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	entries, err := b.driver.ListEntries(ctx)
	if err != nil {
		return fmt.Errorf("list Firecracker builder VMs for cleanup: %w", err)
	}
	for _, entry := range entries {
		if entry.Slot == slot && fctemplate.IsBuilderVMID(entry.ID) {
			if err := b.reapBuildVM(ctx, entry); err != nil {
				return fmt.Errorf("reap Firecracker builder VM: %w", err)
			}
		}
	}
	return nil
}

func matchesBuildGeometry(spec BuildSpec, manifest BundleManifest) bool {
	m := manifest.TemplateManifest
	return m.VCPUs == spec.CPUCount && m.MemMiB == spec.MemoryMB && m.DiskSizeMB == spec.DiskSizeMB
}

func packAndPublishBuild(ctx context.Context, store ArtifactStore, spec BuildSpec, id, workspace string, artifact BuildArtifact) (BundleManifest, error) {
	if err := ctx.Err(); err != nil {
		return BundleManifest{}, err
	}
	actual := artifact.Manifest
	if actual.VCPUs != spec.CPUCount || actual.MemMiB != spec.MemoryMB || actual.DiskSizeMB != spec.DiskSizeMB {
		return BundleManifest{}, errors.New("built artifact geometry does not match the build specification")
	}

	bundlePath := filepath.Join(workspace, bundleObjectName)
	bundle, err := os.OpenFile(bundlePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return BundleManifest{}, fmt.Errorf("create template bundle: %w", err)
	}
	manifest, packErr := PackBundle(ctx, spec.TemplateID, id, artifact.Dir, bundle)
	if err := errors.Join(packErr, bundle.Close()); err != nil {
		return BundleManifest{}, fmt.Errorf("pack template bundle: %w", err)
	}
	if manifest.TemplateManifest != actual {
		return BundleManifest{}, errors.New("packed template manifest does not match the built artifact")
	}
	if err := store.Publish(ctx, spec.TemplateID, id, manifest, bundlePath); err != nil {
		return BundleManifest{}, fmt.Errorf("publish template bundle: %w", err)
	}
	return manifest, nil
}

// Pin before the VM uses the image. The caller owns this pin after success
// or if the VM could not be reaped and may still be using the image.
func (b *FirecrackerBuilder) withBaseImage(ctx context.Context, holder string, build func(string) (BuildArtifact, error)) (artifact BuildArtifact, err error) {
	if b.config.BaseImageDiskPath == "" {
		return build("")
	}
	store := b.baseStore
	rec, err := store.acquireBase(ctx, b.config.BaseImageDiskPath, templateBuildPinPrefix+holder)
	defer func() {
		if err != nil && rec.ID != "" && !errors.Is(err, errBuilderSlotCleanup) {
			err = errors.Join(err, store.setPin(rec.ID, templateBuildPinKind, holder, false))
		}
	}()
	if err != nil {
		return BuildArtifact{}, err
	}
	artifact, err = build(store.imagePath(rec.ID))
	if err == nil && artifact.Manifest.BaseImageSHA256 != rec.SHA256 {
		err = errors.New("built template base image SHA256 does not match the shared base")
	}
	if err != nil {
		return BuildArtifact{}, err
	}
	return artifact, nil
}

func buildOptions(req BuildRequest, cfg FirecrackerBuildConfig, client *oci.Client) (fctemplate.BuildOptions, error) {
	spec := req.Spec
	o := fctemplate.BuildOptions{
		Out: req.OutDir, BaseImage: spec.BaseImage, DockerfileContent: spec.Dockerfile,
		BuildArgs: spec.BuildArgs, StartCmd: spec.StartCmd, ReadyCmd: spec.ReadyCmd,
		WithS3FS: spec.WithS3FS, VCPUs: spec.CPUCount, Memory: spec.MemoryMB, DiskMiB: spec.DiskSizeMB,
		ContainerRuntime: cfg.ContainerRuntime,
	}
	if spec.Preset != fctemplate.BrowserPresetName && (spec.ShmMiB != 0 || len(spec.ChromiumFlags) != 0) {
		return o, errors.New("shmMiB and chromiumFlags require the browser preset")
	}
	if spec.Preset == "" {
		if client != nil && cfg.OCINative() && spec.IsPureOCI() {
			o.UseOCI, o.OCIClient = true, client
		}
		return o, nil
	}
	if cfg.ContainerRuntime == "oci" {
		return o, errors.New("container runtime oci requires a plain base image and does not support presets")
	}
	if o.BaseImage != "" || o.DockerfileContent != "" {
		return o, errors.New("preset conflicts with baseImage or Dockerfile")
	}
	if spec.Preset == fctemplate.BrowserPresetName {
		p := fctemplate.DefaultBrowserPreset()
		p.VCPUs = defaultInt(o.VCPUs, p.VCPUs)
		p.MemoryMiB = defaultInt(o.Memory, p.MemoryMiB)
		p.DiskMiB = defaultInt(o.DiskMiB, p.DiskMiB)
		p.ShmMiB = defaultInt(spec.ShmMiB, p.ShmMiB)
		if len(spec.ChromiumFlags) != 0 {
			p.ChromiumFlags = spec.ChromiumFlags
		}
		o.Browser = &p
		o.VCPUs, o.Memory, o.DiskMiB = p.VCPUs, p.MemoryMiB, p.DiskMiB
		return o, nil
	}
	p, ok := fctemplate.LookupPreset(spec.Preset)
	if !ok {
		return o, errors.New("unknown template preset")
	}
	o.BaseImage, o.WithCodeInterpreter = p.BaseImage, p.IncludeCodeInterpreter
	o.VCPUs = defaultInt(o.VCPUs, 1)
	o.Memory = defaultInt(o.Memory, p.RecommendedMemoryMiB)
	o.DiskMiB = defaultInt(o.DiskMiB, p.RecommendedDiskMiB)
	return o, nil
}

// lineWriter retains only the first maxBuildLogBytes redacted bytes of a
// line, including when an external command splits a secret across writes.
type lineWriter struct {
	mu      sync.Mutex
	logf    func(string)
	redact  *buildArgRedactor
	buf     [maxBuildLogBytes]byte
	used    int
	pending []byte
}

func (w *lineWriter) Write(p []byte) (int, error) {
	n := len(p)
	if w.logf == nil {
		return n, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			w.writeLine(p)
			break
		}
		w.writeLine(p[:i])
		w.emit()
		p = p[i+1:]
	}
	return n, nil
}

func (w *lineWriter) writeLine(p []byte) {
	if w.redact == nil {
		w.used += copy(w.buf[w.used:], p)
		return
	}
	for len(p) > 0 && w.used < len(w.buf) {
		if w.pending == nil {
			w.pending = make([]byte, 0, len(w.buf)+len(w.redact.patterns[0])-1)
		}
		n := min(len(p), cap(w.pending)-len(w.pending))
		w.pending = append(w.pending, p[:n]...)
		p = p[n:]
		w.consumePending(false)
	}
}

func (w *lineWriter) consumePending(final bool) {
	p := w.pending
	for len(p) > 0 && w.used < len(w.buf) {
		n, pending := matchBuildArg(w.redact, p, final)
		if pending {
			break
		}
		if n > 0 {
			w.used += copy(w.buf[w.used:], w.redact.replacement)
			p = p[n:]
		} else {
			w.buf[w.used] = p[0]
			w.used++
			p = p[1:]
		}
	}
	if w.used == len(w.buf) {
		p = nil
	}
	w.pending = w.pending[:copy(w.pending, p)]
}

func (w *lineWriter) emit() {
	w.consumePending(true)
	w.logf(string(bytes.TrimSuffix(w.buf[:w.used], []byte{'\r'})))
	w.used = 0
}

func (w *lineWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.used > 0 || len(w.pending) != 0 {
		w.emit()
	}
	clear(w.pending[:cap(w.pending)])
	w.pending, w.redact = nil, nil
}

// FakeBuilder creates deterministic, sparse template fixtures in-process. The
// fixture's snapshot bytes are not bootable Firecracker state.
type FakeBuilder struct {
	Delay             time.Duration
	OnBuild           func(BuildRequest)
	FailFunc          func(BuildRequest) error
	FirecrackerSHA256 string
	KernelSHA256      string
	EnvdSHA256        string
}

func (b FakeBuilder) Build(ctx context.Context, req BuildRequest, logf func(string)) (BuildArtifact, error) {
	if err := ctx.Err(); err != nil {
		return BuildArtifact{}, err
	}
	o, err := buildOptions(req, FirecrackerBuildConfig{}, nil)
	if err != nil {
		return BuildArtifact{}, err
	}
	if err := fctemplate.ValidateBuildOptions(o); err != nil {
		return BuildArtifact{}, err
	}
	if logf == nil {
		logf = func(string) {}
	}
	logf("fake: preparing template")
	if b.OnBuild != nil {
		b.OnBuild(req)
	}
	if b.Delay > 0 {
		timer := time.NewTimer(b.Delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return BuildArtifact{}, ctx.Err()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return BuildArtifact{}, err
	}
	if b.FailFunc != nil {
		if err := b.FailFunc(req); err != nil {
			return BuildArtifact{}, err
		}
	}
	logf("fake: writing template artifacts")
	if err := os.MkdirAll(req.OutDir, 0700); err != nil {
		return BuildArtifact{}, err
	}
	f, err := os.OpenFile(filepath.Join(req.OutDir, "rootfs.ext4"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return BuildArtifact{}, err
	}
	_, writeErr := f.WriteString("cellglen fake rootfs\n")
	err = f.Truncate(int64(o.DiskMiB) * fctemplate.MiB)
	if err := errors.Join(writeErr, err, f.Close()); err != nil {
		return BuildArtifact{}, err
	}
	for _, file := range []struct{ name, content string }{
		{"snapshot.mem", "cellglen fake snapshot memory\n"},
		{"snapshot.state", "cellglen fake snapshot state\n"},
	} {
		if err := os.WriteFile(filepath.Join(req.OutDir, file.name), []byte(file.content), 0600); err != nil {
			return BuildArtifact{}, err
		}
	}
	if err := fctemplate.WriteAppManifest(o); err != nil {
		return BuildArtifact{}, err
	}
	m := fctemplate.Manifest{
		Schema: o.ManifestSchema(), VCPUs: o.VCPUs, MemMiB: o.Memory,
		DiskSizeMB: o.DiskMiB, DrivePath: firecracker.JailDisk,
		FirecrackerSHA256: fakePin(b.FirecrackerSHA256, "1"),
		KernelSHA256:      fakePin(b.KernelSHA256, "2"),
		EnvdSHA256:        fakePin(b.EnvdSHA256, "3"),
	}
	m, err = m.MeasureContext(ctx, req.OutDir)
	if err != nil {
		return BuildArtifact{}, err
	}
	if err := ctx.Err(); err != nil {
		return BuildArtifact{}, err
	}
	data, err := json.Marshal(m)
	if err != nil {
		return BuildArtifact{}, err
	}
	if err := os.WriteFile(filepath.Join(req.OutDir, "template.json"), data, 0600); err != nil {
		return BuildArtifact{}, err
	}
	logf(fmt.Sprintf("fake: template artifacts ready (%d MiB disk)", o.DiskMiB))
	return BuildArtifact{Dir: req.OutDir, Manifest: m}, nil
}

func fakePin(pin, digit string) string {
	if pin != "" {
		return pin
	}
	return strings.Repeat(digit, 64)
}
