package templatebuild

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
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

	"golang.org/x/sys/unix"
)

const (
	builderHeartbeatInterval = 10 * time.Second
	builderIOTimeout         = 5 * time.Second
	builderJobsDir           = ".builder-jobs"
	builderJobsLock          = ".lock"
)

type BuilderDaemonConfig struct {
	ID                  string                 `json:"id"`
	Listen              string                 `json:"listen"`
	WorkDir             string                 `json:"workDir"`
	Store               StoreConfig            `json:"store"` // Use a shared S3 store in multi-host deployments.
	OCI                 *OCIRegistryConfig     `json:"oci,omitempty"`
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
	profile                         BuilderProfile
	builder                         Builder
	baseStore                       *BaseStore
	pinScope                        string
	store                           ArtifactStore
	total                           int
	ctx                             context.Context
	cancel                          context.CancelFunc

	mu       sync.Mutex
	active   int
	draining bool
	jobs     sync.WaitGroup
}

func NewBuilderServer(cfg BuilderDaemonConfig) (*BuilderServer, error) {
	return newBuilderServer(cfg, nil)
}

// The optional injected builder is a test seam; on success the daemon owns a
// concrete FirecrackerBuilder and joins all its work before closing it.
func newBuilderServer(cfg BuilderDaemonConfig, builder Builder) (_ *BuilderServer, err error) {
	if !ValidBuildID(cfg.ID) {
		return nil, errors.New("invalid builder daemon ID")
	}
	_, port, err := net.SplitHostPort(cfg.Listen)
	if _, portErr := strconv.ParseUint(port, 10, 16); err != nil || portErr != nil {
		return nil, errors.New("builder listen address must be host:port")
	}
	limits, err := NormalizeConfigFields(Config{
		Enabled: true, Backend: "firecracker", WorkDir: cfg.WorkDir, Store: cfg.Store, OCI: cfg.OCI, Firecracker: &cfg.Firecracker,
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
	defer work.Close()
	total := limits.MaxConcurrentBuilds
	if builder == nil {
		const charDevice = os.ModeDevice | os.ModeCharDevice
		if dev, err := os.Stat("/dev/kvm"); err != nil || dev.Mode()&charDevice != charDevice {
			return nil, errors.New("Firecracker builder requires a /dev/kvm character device")
		}
		var fc *FirecrackerBuilder
		fc, err = newFirecrackerBuilder(*limits.Firecracker)
		if err != nil {
			return nil, err
		}
		defer func() {
			if err != nil {
				err = errors.Join(err, fc.Close())
			}
		}()
		total = min(total, cap(fc.slots))
		builder = fc
	}
	var bases *BaseStore
	if fc, ok := builder.(*FirecrackerBuilder); ok {
		bases = fc.baseStore
	} else if limits.Firecracker.BaseStoreDir != "" {
		bases, err = OpenBaseStore(limits.Firecracker.BaseStoreDir)
		if err != nil {
			return nil, fmt.Errorf("open Firecracker base store: %w", err)
		}
	}
	scope := daemonPinScope(cfg)
	if err := recoverBuilderWorkspaces(work, bases, scope); err != nil {
		return nil, fmt.Errorf("recover builder workspaces: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &BuilderServer{
		id: cfg.ID, workDir: cfg.WorkDir, controllerIdentity: cfg.TLS.ControllerIdentity,
		tls: tlsConfig, limits: limits, profile: limits.Firecracker.builderProfile(),
		builder: builder, baseStore: bases, pinScope: scope, store: store, total: total,
		ctx: ctx, cancel: cancel,
	}, nil
}

func openBuilderJobs(work *os.File, create bool) (jobs, lock *os.File, err error) {
	jobs, err = openBundleDirectoryAt(work, builderJobsDir, create)
	if err != nil {
		return nil, nil, err
	}
	lock, err = openBundleRegularAt(int(jobs.Fd()), builderJobsLock)
	if create && errors.Is(err, os.ErrNotExist) {
		lock, err = createBundleFileAt(int(jobs.Fd()), builderJobsLock)
		if errors.Is(err, os.ErrExist) {
			lock, err = openBundleRegularAt(int(jobs.Fd()), builderJobsLock)
		}
	}
	if err != nil {
		jobs.Close()
		return nil, nil, err
	}
	return jobs, lock, nil
}

// The extra separator keeps even short build IDs out of the local Manager's
// <templateID>:<buildID> namespace. A daemon can recover its own pins even
// if the workspace was lost, without clearing another pool member's pins.
func daemonPinScope(cfg BuilderDaemonConfig) string {
	return fmt.Sprintf("daemon:%x:", sha256.Sum256([]byte(cfg.ID+"\x00"+cfg.WorkDir)))
}

func validDaemonWorkspace(name string) bool {
	last := strings.LastIndexByte(name, '-')
	if last < 1 || !ValidBuildID(name[:last]) {
		return false
	}
	token := name[last+1:]
	return len(token) >= 26 && strings.Trim(token, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == ""
}

func lockBuilderJob(ctx context.Context, lock *os.File) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := unix.Flock(int(lock.Fd()), unix.LOCK_SH|unix.LOCK_NB)
		if err != unix.EWOULDBLOCK && err != unix.EINTR {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func workspaceBuildID(name string) (string, bool) {
	last := strings.LastIndexByte(name, '-')
	if last < 1 {
		return "", false
	}
	id, suffix := name[:last], name[last+1:]
	_, err := strconv.ParseUint(suffix, 10, 32)
	return id, err == nil && (len(suffix) == 1 || suffix[0] != '0') && ValidBuildID(id)
}

func recoverBuilderWorkspaces(work *os.File, bases *BaseStore, scope string) error {
	jobs, lock, err := openBuilderJobs(work, true)
	if err != nil {
		return err
	}
	defer jobs.Close()
	defer lock.Close()
	// Another constructor may see the new child before its creator syncs
	// WorkDir. Persist that entry before admitting any jobs that can pin bases.
	if bases != nil {
		if err := work.Sync(); err != nil {
			return err
		}
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); errors.Is(err, unix.EWOULDBLOCK) {
		return nil // Another daemon is still building, or already recovering.
	} else if err != nil {
		return err
	}

	entries, err := jobs.ReadDir(-1)
	if err != nil {
		return err
	}
	pins := make(map[string]struct{})
	var abandoned []string
	jobsPath, workPath := bundleFDPath(jobs.Fd()), bundleFDPath(work.Fd())
	for _, entry := range entries {
		if !entry.IsDir() || !validDaemonWorkspace(entry.Name()) {
			continue
		}
		abandoned = append(abandoned, filepath.Join(jobsPath, entry.Name()))
	}

	// Older daemons built directly in WorkDir. The temp name alone is not
	// proof of ownership: look for the known staging layout or an exact
	// matching build pin if the crash happened before creating artifacts.
	entries, err = work.ReadDir(-1)
	if err != nil {
		return err
	}
	var legacyPins map[string][]string
	for _, entry := range entries {
		id, valid := workspaceBuildID(entry.Name())
		if !valid || !entry.IsDir() {
			continue
		}
		legacy, empty, err := legacyBuilderWorkspace(work, entry.Name())
		if err != nil {
			return err
		}
		if !legacy {
			continue
		}
		if bases != nil && legacyPins == nil {
			legacyPins = make(map[string][]string)
			keys, err := bases.buildPins("")
			if err != nil {
				return err
			}
			for key := range keys {
				_, buildID, _ := strings.Cut(strings.TrimPrefix(key, templateBuildPinPrefix), ":")
				legacyPins[buildID] = append(legacyPins[buildID], key)
			}
		}
		if empty && len(legacyPins[id]) == 0 {
			continue
		}
		for _, key := range legacyPins[id] {
			pins[key] = struct{}{}
		}
		abandoned = append(abandoned, filepath.Join(workPath, entry.Name()))
	}

	// Keep the workspace as proof of ownership until pin release is durable.
	if bases != nil {
		if err := bases.clearBuilderPins(scope, pins); err != nil {
			return err
		}
	}
	for _, path := range abandoned {
		if err := os.RemoveAll(path); err != nil {
			return err
		}
	}
	return nil
}

func legacyBuilderWorkspace(parent *os.File, name string) (recognized, empty bool, err error) {
	dir, err := openBundleDirectoryAt(parent, name, false)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOTDIR) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	defer dir.Close()
	fi, err := dir.Stat()
	if err != nil {
		return false, false, err
	}
	if fi.Mode().Perm() != 0700 {
		return false, false, nil
	}
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return false, false, err
	}
	for _, entry := range entries {
		base := entry.Name()
		if base == "template" && entry.IsDir() || base == bundleObjectName && entry.Type().IsRegular() {
			continue
		}
		if entry.IsDir() && strings.HasPrefix(base, "template-disk-") {
			if id, valid := workspaceBuildID(base); valid && id == "template-disk" {
				continue
			}
		}
		return false, false, nil
	}
	return true, len(entries) == 0, nil
}

// Drain refuses new jobs without interrupting accepted jobs.
func (b *BuilderServer) Drain() {
	b.mu.Lock()
	b.draining = true
	b.mu.Unlock()
}

// Close stops accepting jobs, cancels and joins active jobs, and releases the
// daemon's own registry client.
func (b *BuilderServer) Close() error {
	b.Drain()
	b.cancel()
	b.jobs.Wait()
	if fc, ok := b.builder.(*FirecrackerBuilder); ok {
		return fc.Close()
	}
	return nil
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
	case <-b.ctx.Done():
		_ = srv.Close()
		<-done
	case err = <-done:
		b.Drain()
		_ = srv.Close()
	}
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return errors.Join(err, b.Close())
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
		// Older controllers disallow unknown JSON fields. Only send the
		// extended status to probes that explicitly understand the profile.
		if r.Header.Get(builderProfileHeader) == "1" {
			status.Arch, status.OCINative = b.profile.Arch, b.profile.OCINative
			status.VolumeSlots, status.Balloon, status.Vsock = b.profile.VolumeSlots, b.profile.Balloon, b.profile.Vsock
		}
		w.Header().Set("Vary", builderProfileHeader)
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
	streamCtx, cancelStream := context.WithCancel(r.Context())
	defer cancelStream()
	stop := context.AfterFunc(b.ctx, cancelStream)
	defer stop()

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
		case <-streamCtx.Done():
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
	work, err := openBundleDirectory(b.workDir, false, nil)
	if err != nil {
		return BundleManifest{}, fmt.Errorf("open builder work directory: %w", err)
	}
	jobs, lock, err := openBuilderJobs(work, false)
	work.Close()
	if err != nil {
		return BundleManifest{}, fmt.Errorf("open builder workspace lease: %w", err)
	}
	defer jobs.Close()
	defer lock.Close()
	if err := lockBuilderJob(ctx, lock); err != nil {
		return BundleManifest{}, fmt.Errorf("take builder workspace lease: %w", err)
	}
	name := req.BuildID + "-" + rand.Text()
	staged := filepath.Join(bundleFDPath(jobs.Fd()), name)
	if err := os.Mkdir(staged, 0700); err != nil {
		return BundleManifest{}, fmt.Errorf("create builder workspace: %w", err)
	}
	var holder string
	defer func() {
		if errors.Is(err, errBuilderSlotCleanup) {
			return // Leave the workspace and base pin until restart reaps the VM.
		}
		if holder != "" {
			// Only this daemon used the pin. Execution hosts must provision
			// their matching shared base independently of the builder's disk.
			if pinErr := b.baseStore.clearPins(map[string]struct{}{templateBuildPinPrefix + holder: {}}); pinErr != nil {
				slog.Error("cannot release remote builder base pin", "buildID", req.BuildID, "error", pinErr)
				return // Leave recovery evidence for the next start.
			}
		}
		if cleanupErr := os.RemoveAll(staged); cleanupErr != nil {
			b.Drain()
			err = errors.Join(err, fmt.Errorf("remove builder workspace: %w", cleanupErr))
		}
	}()
	if b.baseStore != nil {
		// Persist the workspace before acquiring its pin. Recovery must
		// still be able to identify the holder after a crash or power loss.
		if err := jobs.Sync(); err != nil {
			return BundleManifest{}, fmt.Errorf("persist builder workspace: %w", err)
		}
		holder = b.pinScope + name
	}
	workspace := filepath.Join(b.workDir, builderJobsDir, name)
	req.OutDir = filepath.Join(workspace, "template")
	var artifact BuildArtifact
	if fc, ok := b.builder.(*FirecrackerBuilder); ok {
		artifact, err = fc.build(ctx, req, holder, logf)
	} else {
		artifact, err = b.builder.Build(ctx, req, logf)
	}
	if err != nil {
		if errors.Is(err, errBuilderSlotCleanup) {
			b.Drain()
		}
		return BundleManifest{}, fmt.Errorf("build template: %w", err)
	}
	if baseID := artifact.Manifest.BaseImageSHA256; baseID != "" {
		if b.baseStore == nil {
			return BundleManifest{}, errors.New("built template needs a shared base but no base store is configured")
		}
		if err := b.baseStore.requireBuildPin(baseID, holder); err != nil {
			return BundleManifest{}, fmt.Errorf("check template base pin: %w", err)
		}
	}
	return packAndPublishBuild(ctx, b.store, req.Spec, req.BuildID, workspace, artifact)
}
