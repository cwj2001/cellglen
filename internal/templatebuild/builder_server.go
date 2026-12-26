package templatebuild

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	builderHeartbeatInterval = 10 * time.Second
	builderIOTimeout         = 5 * time.Second
)

type BuilderDaemonConfig struct {
	ID                  string                 `json:"id"`
	Listen              string                 `json:"listen"`
	WorkDir             string                 `json:"workDir"`
	Store               StoreConfig            `json:"store"` // Use a shared S3 store in multi-host deployments.
	Firecracker         FirecrackerBuildConfig `json:"firecracker"`
	TLS                 RemoteBuilderTLSConfig `json:"tls"`
	MaxConcurrentBuilds int                    `json:"maxConcurrentBuilds,omitempty"`
	BuildTimeoutSeconds int                    `json:"buildTimeoutSeconds,omitempty"`
}

// BuilderServer serves build capacity and jobs over mTLS. It has no access to
// controller metadata and never assigns a public template name itself.
type BuilderServer struct {
	id, workDir, controllerIdentity string
	tls                             *tls.Config
	limits                          Config
	builder                         Builder
	store                           ArtifactStore
	total                           int

	mu       sync.Mutex
	active   int
	draining bool
	jobs     sync.WaitGroup
}

func NewBuilderServer(cfg BuilderDaemonConfig) (*BuilderServer, error) {
	return newBuilderServer(cfg, nil)
}

func newBuilderServer(cfg BuilderDaemonConfig, builder Builder) (*BuilderServer, error) {
	if !ValidBuildID(cfg.ID) {
		return nil, errors.New("invalid builder daemon ID")
	}
	_, port, err := net.SplitHostPort(cfg.Listen)
	if _, portErr := strconv.ParseUint(port, 10, 16); err != nil || portErr != nil {
		return nil, errors.New("builder listen address must be host:port")
	}
	limits, err := NormalizeConfigFields(Config{
		Enabled: true, Backend: "firecracker", WorkDir: cfg.WorkDir, Store: cfg.Store, Firecracker: &cfg.Firecracker,
		MaxConcurrentBuilds: cfg.MaxConcurrentBuilds, BuildTimeoutSeconds: cfg.BuildTimeoutSeconds,
		// The controller can impose narrower limits. The daemon must accept
		// the full supported domain of already-normalized controller specs.
		MaxCPUCount: 32, MaxMemoryMB: 1 << 20, MaxDiskSizeMB: 1 << 20, MaxDockerfileBytes: 256 << 10,
	})
	if err != nil {
		return nil, err
	}
	tlsConfig, err := cfg.TLS.tlsConfig(true)
	if err != nil {
		return nil, err
	}
	store, err := OpenStore(limits.Store)
	if err != nil {
		return nil, fmt.Errorf("open builder artifact store: %w", err)
	}
	work, err := openBundleDirectory(cfg.WorkDir, true, nil)
	if err != nil {
		return nil, fmt.Errorf("open builder work directory: %w", err)
	}
	work.Close()
	total := limits.MaxConcurrentBuilds
	if builder == nil {
		const charDevice = os.ModeDevice | os.ModeCharDevice
		if dev, err := os.Stat("/dev/kvm"); err != nil || dev.Mode()&charDevice != charDevice {
			return nil, errors.New("Firecracker builder requires a /dev/kvm character device")
		}
		fc, err := newFirecrackerBuilder(*limits.Firecracker)
		if err != nil {
			return nil, err
		}
		total = min(total, cap(fc.slots))
		builder = fc
	}
	return &BuilderServer{
		id: cfg.ID, workDir: cfg.WorkDir, controllerIdentity: cfg.TLS.ControllerIdentity,
		tls: tlsConfig, limits: limits, builder: builder, store: store, total: total,
	}, nil
}

// Drain refuses new jobs without interrupting accepted jobs.
func (b *BuilderServer) Drain() {
	b.mu.Lock()
	b.draining = true
	b.mu.Unlock()
}

// Serve owns listener and cancels/joins all accepted work on shutdown.
func (b *BuilderServer) Serve(ctx context.Context, listener net.Listener) error {
	srv := &http.Server{
		Handler:           b,
		TLSConfig:         b.tls,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: builderIOTimeout,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(listener, "", "") }()
	var err error
	select {
	case <-ctx.Done():
		b.Drain()
		_ = srv.Close()
		<-done
	case err = <-done:
		b.Drain()
		_ = srv.Close()
	}
	b.jobs.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (b *BuilderServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !verifiedBuilderPeer(r.TLS, b.controllerIdentity) {
		http.Error(w, "unauthorized builder client", http.StatusForbidden)
		return
	}
	switch r.URL.Path {
	case builderStatusPath:
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		b.mu.Lock()
		status := BuilderStatusResponse{BuilderID: b.id, TotalSlots: b.total, AvailableSlots: b.total - b.active, Draining: b.draining}
		b.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(status)
	case builderBuildsPath:
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		b.serveBuild(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (b *BuilderServer) accept() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.draining || b.active == b.total {
		return false
	}
	b.active++
	b.jobs.Add(1)
	return true
}

func (b *BuilderServer) release() {
	b.mu.Lock()
	b.active--
	b.mu.Unlock()
	b.jobs.Done()
}

func (b *BuilderServer) serveBuild(w http.ResponseWriter, r *http.Request) {
	control := http.NewResponseController(w)
	_ = control.SetReadDeadline(time.Now().Add(builderIOTimeout))
	var wire RemoteBuildWireRequest
	if err := decodeBuilderJSON(http.MaxBytesReader(w, r.Body, maxBuilderRequest), maxBuilderRequest, &wire); err != nil || !ValidBuildID(wire.BuildID) {
		http.Error(w, "invalid build request", http.StatusBadRequest)
		return
	}
	_ = control.SetReadDeadline(time.Time{})
	spec, err := ValidateSpec(wire.Spec, b.limits)
	if err != nil {
		http.Error(w, "invalid build specification", http.StatusBadRequest)
		return
	}
	if !b.accept() {
		http.Error(w, "builder unavailable: draining or no free slot", http.StatusServiceUnavailable)
		return
	}
	defer b.release()

	w.Header().Set("Content-Type", builderContentType)
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	write := func(event RemoteBuildStreamEvent) error {
		_ = control.SetWriteDeadline(time.Now().Add(builderIOTimeout))
		defer control.SetWriteDeadline(time.Time{})
		if err := enc.Encode(event); err != nil {
			return err
		}
		return control.Flush()
	}
	// Flush acceptance before starting work. Never return a retryable status
	// code for work that could already have started on this endpoint.
	heartbeat := RemoteBuildStreamEvent{Type: "heartbeat"}
	if err := write(heartbeat); err != nil {
		return
	}
	tick := time.NewTicker(builderHeartbeatInterval)
	defer tick.Stop()
	streamCtx, cancelStream := context.WithCancel(r.Context())
	ctx, cancel := context.WithTimeout(streamCtx, time.Duration(b.limits.BuildTimeoutSeconds)*time.Second)
	done := make(chan struct{})
	events := make(chan RemoteBuildStreamEvent, 16)
	defer func() {
		cancelStream()
		cancel()
		<-done // Includes builder VM reap, pin release and workspace removal.
	}()
	go func() {
		defer close(done)
		manifest, err := b.build(ctx, BuildRequest{BuildID: wire.BuildID, Spec: spec}, func(line string) {
			select {
			case events <- RemoteBuildStreamEvent{Type: "log", Line: strings.Clone(line[:min(len(line), maxBuildLogBytes)])}:
			case <-ctx.Done():
			}
		})
		event := RemoteBuildStreamEvent{Type: "result", Manifest: &manifest}
		if err != nil {
			slog.Warn("remote template build failed", "buildID", wire.BuildID, "error", err)
			msg := err.Error()
			event = RemoteBuildStreamEvent{Type: "error", Code: "build_failed", Message: msg[:min(len(msg), maxBuildLogBytes)]}
		}
		select {
		case events <- event:
		case <-streamCtx.Done():
		}
	}()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
			if err := write(heartbeat); err != nil {
				return
			}
		case event := <-events:
			if err := write(event); err != nil || event.Type != "log" {
				return
			}
		}
	}
}

func (b *BuilderServer) build(ctx context.Context, req BuildRequest, logf func(string)) (_ BundleManifest, err error) {
	if err := ctx.Err(); err != nil {
		return BundleManifest{}, err
	}
	workspace, err := os.MkdirTemp(b.workDir, req.BuildID+"-")
	if err != nil {
		return BundleManifest{}, fmt.Errorf("create builder workspace: %w", err)
	}
	defer func() {
		if cleanupErr := os.RemoveAll(workspace); cleanupErr != nil {
			b.Drain()
			err = errors.Join(err, fmt.Errorf("remove builder workspace: %w", cleanupErr))
		}
	}()
	req.OutDir = filepath.Join(workspace, "template")
	artifact, err := b.builder.Build(ctx, req, logf)
	if err != nil {
		if errors.Is(err, errBuilderSlotCleanup) {
			b.Drain()
		}
		return BundleManifest{}, fmt.Errorf("build template: %w", err)
	}
	if baseID := artifact.Manifest.BaseImageSHA256; baseID != "" {
		fc, ok := b.builder.(*FirecrackerBuilder)
		if !ok || fc.baseStore == nil {
			return BundleManifest{}, errors.New("built template needs a shared base but no base store is configured")
		}
		// Only this daemon used the base pin. Execution hosts must provision
		// their matching shared base independently of the builder's disk.
		holder := buildBaseHolder(req.Spec.TemplateID, req.BuildID)
		defer func() {
			if err := fc.baseStore.setPin(baseID, templateBuildPinKind, holder, false); err != nil {
				slog.Error("cannot release remote builder base pin", "buildID", req.BuildID, "error", err)
			}
		}()
		if err := fc.baseStore.requireBuildPin(baseID, holder); err != nil {
			return BundleManifest{}, fmt.Errorf("check template base pin: %w", err)
		}
	}
	return packAndPublishBuild(ctx, b.store, req.Spec, req.BuildID, workspace, artifact)
}
