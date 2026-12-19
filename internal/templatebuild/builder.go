package templatebuild

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/fctemplate"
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
	config FirecrackerBuildConfig
	slots  chan int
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

func newFirecrackerBuilder(cfg FirecrackerBuildConfig) (*FirecrackerBuilder, error) {
	jail, err := firecracker.LoadJailConfig(firecracker.JailConfigPath)
	if err != nil {
		return nil, err
	}
	cfg, err = builderSlots(cfg, jail.Slots)
	if err != nil {
		return nil, err
	}
	b := &FirecrackerBuilder{config: cfg, slots: make(chan int, cfg.SlotMax-cfg.SlotMin+1)}
	for slot := cfg.SlotMin; slot <= cfg.SlotMax; slot++ {
		b.slots <- slot
	}
	return b, nil
}

func (b *FirecrackerBuilder) Build(ctx context.Context, req BuildRequest, logf func(string)) (BuildArtifact, error) {
	var slot int
	select {
	case slot = <-b.slots:
		defer func() { b.slots <- slot }()
	case <-ctx.Done():
		return BuildArtifact{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return BuildArtifact{}, err
	}
	cfg := b.config
	stdout, stderr := lineWriter{logf: logf}, lineWriter{logf: logf}
	defer stdout.flush()
	defer stderr.flush()
	o := buildOptions(req)
	o.Helper, o.Envd, o.Source = cfg.Helper, cfg.Envd, cfg.Source
	o.ContainerRuntime, o.Slot, o.Group = cfg.ContainerRuntime, slot, cfg.Group
	o.Stdout, o.Stderr = &stdout, &stderr
	if err := fctemplate.Build(ctx, o); err != nil {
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
}

func buildOptions(req BuildRequest) fctemplate.BuildOptions {
	spec := req.Spec
	return fctemplate.BuildOptions{
		Out: req.OutDir, BaseImage: spec.BaseImage, DockerfileContent: spec.Dockerfile,
		BuildArgs: spec.BuildArgs, StartCmd: spec.StartCmd, ReadyCmd: spec.ReadyCmd,
		WithS3FS: spec.WithS3FS, VCPUs: spec.CPUCount, Memory: spec.MemoryMB, DiskMiB: spec.DiskSizeMB,
	}
}

// lineWriter retains only the first maxBuildLogBytes bytes of a pending line,
// including when an external command writes a line in several chunks.
type lineWriter struct {
	mu   sync.Mutex
	logf func(string)
	buf  [maxBuildLogBytes]byte
	used int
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
			w.used += copy(w.buf[w.used:], p)
			break
		}
		w.used += copy(w.buf[w.used:], p[:i])
		w.emit()
		p = p[i+1:]
	}
	return n, nil
}

func (w *lineWriter) emit() {
	w.logf(string(bytes.TrimSuffix(w.buf[:w.used], []byte{'\r'})))
	w.used = 0
}

func (w *lineWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.used > 0 {
		w.emit()
	}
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
	o := buildOptions(req)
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
	err = f.Truncate(int64(req.Spec.DiskSizeMB) * fctemplate.MiB)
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
		Schema: fctemplate.Schema, VCPUs: req.Spec.CPUCount, MemMiB: req.Spec.MemoryMB,
		DiskSizeMB: req.Spec.DiskSizeMB, DrivePath: firecracker.JailDisk,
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
	logf(fmt.Sprintf("fake: template artifacts ready (%d MiB disk)", req.Spec.DiskSizeMB))
	return BuildArtifact{Dir: req.OutDir, Manifest: m}, nil
}

func fakePin(pin, digit string) string {
	if pin != "" {
		return pin
	}
	return strings.Repeat(digit, 64)
}
