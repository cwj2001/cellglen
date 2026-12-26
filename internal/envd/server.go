// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

// Package envd implements CellGlen's native pure-Go guest daemon speaking the
// open E2B guest wire protocol (REST + ConnectRPC) and CellGlen host contracts.
package envd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"golang.org/x/sys/unix"

	"github.com/cwj2001/cellglen/internal/guestvolume"
	"github.com/cwj2001/cellglen/internal/oci"
)

const (
	// DefaultVersion satisfies core.ValidEnvdVersion and official E2B 2.55.0
	// JS/Python SDK semver capability gates (>= 0.5.7).
	DefaultVersion = "0.10.0+cellglen.native1"

	maxInitBodyBytes        = 2 << 20
	maxRotationBodyBytes    = 4096
	maxRuntimeSyncBodyBytes = 4096
	maxEntropySeedBytes     = 64

	workspaceCheckpointsPath = "/workspace/checkpoints"
)

// Config configures a native cellglen-envd Server instance.
type Config struct {
	Version    string
	VsockPort  uint32 `json:"vsockPort,omitempty"`
	VsockOnly  bool   `json:"vsockOnly,omitempty"`
	IsNotFC    bool
	CgroupRoot string
	Debug      bool
	// Static guests supply image defaults before the worker sends its
	// legacy /init defaults. A nil DefaultEnvs inherits the daemon's env.
	DefaultUser          string
	DefaultWorkdir       string
	DefaultEnvs          map[string]string
	PasswdPath           string
	GroupPath            string
	ProcRoot             string
	DiskPath             string
	StorageDir           string
	HostsPath            string
	BrokerCADir          string
	SystemCABundlePath   string
	StorageRunner        func(context.Context, time.Duration) error
	StorageExpectedOwner func() (uint32, uint32)
	NetworkRootDir       string
	NetworkExpectedOwner func() (uint32, uint32)
	NetworkIPRunner      func(context.Context, ...string) error
	// RuntimeSync lets embedded guests supply their own clock, entropy and
	// identity operations. The seed is borrowed only for the call.
	RuntimeSync func(timestampUnixNano int64, seed []byte, rotateIdentity bool) error

	WorkspaceCheckpointRoot string // Defaults to /workspace.
	TarExtractLimits        TarExtractLimits
}

// Server serves all guest REST and ConnectRPC endpoints.
type Server struct {
	cfg Config

	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc

	initialized    atomic.Bool
	storageClaimed atomic.Bool
	initLock       *ctxLock
	guestVolumes   guestVolumeControl
	sharedFSMu     sync.Mutex
	sharedMounts   *sharedMountGroup // guarded by sharedFSMu
	tokens         tokenStore
	restoreHook    atomic.Pointer[restoreHook]

	defaultsMu          sync.RWMutex
	defUser             string
	defWorkdir          string
	defEnvs             map[string]string
	brokerEnvKeys       map[string]struct{}
	brokerCAEnvDefaults map[string]string // inherited values restored when no broker CA is installed

	users    userDB
	cgroups  *cgroupManager
	metrics  *metricsCollector
	procs    *processManager
	shells   *PTYSessionStore
	watchers *watcherRegistry

	checkpointsMu sync.Mutex
	checkpointers map[string]*WorkspaceCheckpointer

	storageDir           string
	hostsPath            string
	brokerCADir          string
	systemCABundlePath   string
	storageRunner        func(context.Context, time.Duration) error
	storageExpectedOwner func() (uint32, uint32)
	networkRootDir       string
	networkExpectedOwner func() (uint32, uint32)
	networkIPRunner      func(context.Context, ...string) error

	setWallClock      func(int64) error
	injectEntropy     func([]byte) error
	machineIDPath     string
	bootIDPath        string
	bootIDStagingPath string
	bindBootID        func(source, target string) error

	reapStop chan struct{}
	reapOnce sync.Once
}

// NewServer constructs a configured Server ready to serve requests immediately.
func NewServer(cfg Config) *Server {
	if cfg.Version == "" {
		cfg.Version = DefaultVersion
	}
	ctx, cancel := context.WithCancel(context.Background())

	uDB := defaultUserDB()
	if cfg.PasswdPath != "" {
		uDB.passwdPath = cfg.PasswdPath
	}
	if cfg.GroupPath != "" {
		uDB.groupPath = cfg.GroupPath
	}

	mc := newMetricsCollector()
	if cfg.ProcRoot != "" {
		mc.procRoot = cfg.ProcRoot
		mc.prevCPU = readCPUSample(mc.procRoot + "/stat")
	}
	if cfg.DiskPath != "" {
		mc.diskPath = cfg.DiskPath
	}

	cg := newCgroupManager(cfg.CgroupRoot)

	// Capture inherited guest image environment defaults (excluding per-user
	// session vars that must follow the selected execution user) and enforce
	// protected E2B_SANDBOX mode.
	initialEnvs := make(map[string]string, len(cfg.DefaultEnvs))
	if cfg.DefaultEnvs != nil {
		for k, v := range cfg.DefaultEnvs {
			initialEnvs[k] = v
		}
		cfg.DefaultEnvs = nil
	} else {
		for _, kv := range os.Environ() {
			if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
				initialEnvs[k] = v
			}
		}
	}
	for _, key := range []string{"HOME", "USER", "LOGNAME", "PWD", "SHLVL", "_"} {
		delete(initialEnvs, key)
	}
	initialEnvs["E2B_SANDBOX"] = strconv.FormatBool(!cfg.IsNotFC)
	var brokerCAEnvDefaults map[string]string
	for _, key := range brokerCAEnvKeys {
		if value, ok := initialEnvs[key]; ok {
			if brokerCAEnvDefaults == nil {
				brokerCAEnvDefaults = make(map[string]string)
			}
			brokerCAEnvDefaults[key] = value
		}
	}
	defaultUser := cfg.DefaultUser
	if defaultUser == "" {
		defaultUser = "user"
	}

	storageDir := defaultStorageDir
	if cfg.StorageDir != "" {
		storageDir = cfg.StorageDir
	}
	hostsPath := defaultHostsPath
	if cfg.HostsPath != "" {
		hostsPath = cfg.HostsPath
	}
	brokerCADir := defaultBrokerCADir
	if cfg.BrokerCADir != "" {
		brokerCADir = cfg.BrokerCADir
	}
	systemCABundlePath := cfg.SystemCABundlePath
	if systemCABundlePath == "" {
		systemCABundlePath = systemCABundle("/")
	}

	s := &Server{
		cfg:                  cfg,
		shutdownCtx:          ctx,
		shutdownCancel:       cancel,
		initLock:             newCtxLock(),
		guestVolumes:         newGuestVolumeControl(),
		defUser:              defaultUser,
		defWorkdir:           cfg.DefaultWorkdir,
		defEnvs:              initialEnvs,
		brokerCAEnvDefaults:  brokerCAEnvDefaults,
		users:                uDB,
		cgroups:              cg,
		metrics:              mc,
		procs:                newProcessManager(cg),
		shells:               NewPTYSessionStore(PTYSessionStoreConfig{IdleTimeout: 30 * time.Minute, SweepInterval: time.Minute}),
		watchers:             newWatcherRegistry(),
		storageDir:           storageDir,
		hostsPath:            hostsPath,
		brokerCADir:          brokerCADir,
		systemCABundlePath:   systemCABundlePath,
		storageRunner:        cfg.StorageRunner,
		storageExpectedOwner: cfg.StorageExpectedOwner,
		networkRootDir:       cfg.NetworkRootDir,
		networkExpectedOwner: cfg.NetworkExpectedOwner,
		networkIPRunner:      cfg.NetworkIPRunner,
		setWallClock:         setGuestWallClock,
		injectEntropy:        injectGuestEntropy,
		machineIDPath:        "/etc/machine-id",
		bootIDPath:           "/proc/sys/kernel/random/boot_id",
		bootIDStagingPath:    "/run/.cellglen-boot-id",
		bindBootID:           bindGuestBootID,
		reapStop:             make(chan struct{}),
	}

	if os.Getpid() == 1 {
		go s.pid1ReapLoop()
	}
	return s
}

func (s *Server) pid1ReapLoop() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.reapStop:
			return
		case <-ticker.C:
			s.procs.reapOrphanedZombies()
		}
	}
}

// Close releases background watchers and terminates managed processes cleanly.
func (s *Server) Close() {
	s.reapOnce.Do(func() { close(s.reapStop) })
	s.shutdownCancel()
	_ = s.ShutdownSharedFS()
	s.watchers.closeAll()
	s.procs.shutdownAll()
	_ = s.shells.Close()
}

var errNoListeners = errors.New("at least one listener is required")

// OpenListeners binds TCP first, then the optional AF_VSOCK port.
func OpenListeners(tcpAddr string, vsockPort uint32, vsockOnly bool) ([]net.Listener, error) {
	if vsockOnly && vsockPort == 0 {
		return nil, errors.New("-vsock-only requires vsock port")
	}
	if vsockPort == VsockPortAny {
		return nil, ErrInvalidVsockPort
	}
	if tcpAddr == "" && vsockPort == 0 {
		return nil, errNoListeners
	}

	listeners := make([]net.Listener, 0, 2)
	if !vsockOnly && tcpAddr != "" {
		ln, err := net.Listen("tcp", tcpAddr)
		if err != nil {
			return nil, fmt.Errorf("listen on %s: %w", tcpAddr, err)
		}
		listeners = append(listeners, ln)
	}
	if vsockPort != 0 {
		ln, err := ListenVsock(vsockPort)
		if err != nil {
			for _, bound := range listeners {
				_ = bound.Close()
			}
			return nil, fmt.Errorf("listen on vsock port %d: %w", vsockPort, err)
		}
		listeners = append(listeners, ln)
	}
	return listeners, nil
}

// Serve runs HTTP and h2c on all listeners until cancellation or a serve error.
// With no listeners, it binds the configured AF_VSOCK port.
func (s *Server) Serve(ctx context.Context, listeners ...net.Listener) error {
	if len(listeners) == 0 {
		if s.cfg.VsockPort == 0 {
			return errNoListeners
		}
		var err error
		listeners, err = OpenListeners("", s.cfg.VsockPort, s.cfg.VsockOnly)
		if err != nil {
			return err
		}
	}

	httpServer := &http.Server{
		Handler:           h2c.NewHandler(s.Handler(), &http2.Server{}),
		ReadHeaderTimeout: 30 * time.Second,
	}
	errCh := make(chan error, len(listeners))
	for _, ln := range listeners {
		go func() { errCh <- httpServer.Serve(ln) }()
	}

	done := ctx.Done()
	var firstErr error
	for remaining := len(listeners); remaining > 0; {
		select {
		case <-done:
			done = nil
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = httpServer.Shutdown(shutCtx)
			cancel()
		case err := <-errCh:
			remaining--
			if firstErr == nil && !errors.Is(err, http.ErrServerClosed) {
				firstErr = err
				_ = httpServer.Close()
			}
		}
	}
	return firstErr
}

// Handler returns the root http.Handler routing REST and ConnectRPC requests.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	// Match before cleaning so an invalid checkpoint name cannot change the route.
	if r.URL.Path == workspaceCheckpointsPath || strings.HasPrefix(r.URL.Path, workspaceCheckpointsPath+"/") {
		s.handleWorkspaceCheckpoints(w, r)
		return
	}
	p := path.Clean("/" + r.URL.Path)

	if strings.HasPrefix(p, "/process.Process/") {
		s.handleProcessRPC(w, r, strings.TrimPrefix(p, "/process.Process/"))
		return
	}
	if strings.HasPrefix(p, "/filesystem.Filesystem/") {
		s.handleFilesystemRPC(w, r, strings.TrimPrefix(p, "/filesystem.Filesystem/"))
		return
	}

	switch p {
	case guestvolume.MountPath, guestvolume.UnmountPath, guestvolume.SyncPath:
		if r.URL.EscapedPath() != p || r.URL.RawQuery != "" {
			writeJSONError(w, http.StatusNotFound, "not found")
			return
		}
		s.handleGuestVolume(w, r)
	case "/health":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleHealth(w, r)
	case "/init":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleInit(w, r)
	case "/identity/rotate":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleIdentityRotate(w, r)
	case "/bootstrap/storage-v1":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleStorageBootstrap(w, r)
	case "/bootstrap/sharedfs-v1":
		s.HandleBootstrapSharedFS(w, r)
	case "/bootstrap/network-v1":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleNetworkBootstrap(w, r)
	case "/bootstrap/restore-v1":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleRestoreBootstrap(w, r)
	case "/bootstrap/after-restore-v1":
		s.stageRestoreHook(w, r)
	case "/bootstrap/runtime-sync-v1":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleRuntimeSync(w, r)
	case "/broker/ca":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleBrokerCA(w, r)
	case "/freeze":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleFreeze(w, r)
	case "/unfreeze":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleUnfreeze(w, r)
	case "/fsfreeze":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleFSFreeze(w, r, true)
	case "/fsthaw":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleFSFreeze(w, r, false)
	case "/collapse":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleCollapse(w, r)
	case "/envs":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleGetEnvs(w, r)
	case "/metrics":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleGetMetrics(w, r)
	case "/pty", "/pty/attach", "/pty/input", "/pty/resize":
		s.handlePTY(w, r, p)
	case "/exec":
		s.handleExec(w, r)
	case "/files":
		switch r.Method {
		case http.MethodGet:
			s.handleGetFiles(w, r)
		case http.MethodPost:
			s.handlePostFiles(w, r)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case "/files/compose":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handlePostFilesCompose(w, r)
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) defaultUser() string {
	s.defaultsMu.RLock()
	defer s.defaultsMu.RUnlock()
	if s.defUser == "" {
		return "user"
	}
	return s.defUser
}

func (s *Server) resolveBaseDir(u UserInfo) string {
	s.defaultsMu.RLock()
	defUser := s.defUser
	defWorkdir := s.defWorkdir
	s.defaultsMu.RUnlock()
	if defWorkdir != "" {
		name, _, _ := strings.Cut(defUser, ":")
		uid, numeric := parseUint32Strict(name)
		if numeric && u.UID == uid || !numeric && u.Username == name {
			return defWorkdir
		}
	}
	return u.HomeDir
}

func (s *Server) copyDefaultEnvs() map[string]string {
	s.defaultsMu.RLock()
	defer s.defaultsMu.RUnlock()
	out := make(map[string]string, len(s.defEnvs))
	for k, v := range s.defEnvs {
		out[k] = v
	}
	return out
}

func (s *Server) resolveRPCUser(r *http.Request) (UserInfo, error) {
	name := ""
	if basicUser, _, ok := r.BasicAuth(); ok && basicUser != "" {
		name = basicUser
	}
	if name == "" {
		name = s.defaultUser()
	}
	return s.users.lookupUser(name)
}

func (s *Server) resolveHTTPUser(r *http.Request, explicit string) (UserInfo, error) {
	name := explicit
	if name == "" {
		name = r.URL.Query().Get("username")
	}
	if name == "" {
		if basicUser, _, ok := r.BasicAuth(); ok && basicUser != "" {
			name = basicUser
		}
	}
	if name == "" {
		name = s.defaultUser()
	}
	return s.users.lookupUser(name)
}

// ---- Core REST endpoints ----

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "")
	w.Header().Set("X-Envd-Version", s.cfg.Version)
	w.Header().Set("X-Envd-Guest-Network", "native-v1")
	w.Header().Set("X-Envd-Process-Env-Mode", "explicit-v1")
	// This is an advertisement for a pristine one-shot /init, not the
	// "ready-v1" acknowledgement that initialization installed a token.
	if !s.initialized.Load() && s.initLock.TryAcquire() {
		if !s.initialized.Load() {
			w.Header().Set("X-Envd-Init-Ready", "init-ready-v1")
		}
		s.initLock.Release()
	}
	w.Header().Set(restoreBootstrapHeader, "restore-v1")
	w.WriteHeader(http.StatusNoContent)
}

type initRequest struct {
	AccessToken       *string             `json:"accessToken"`
	DefaultUser       *string             `json:"defaultUser"`
	DefaultWorkdir    *string             `json:"defaultWorkdir"`
	EnvVars           map[string]string   `json:"envVars"`
	Timestamp         *string             `json:"timestamp"`
	EntropySeedBase64 string              `json:"entropySeedBase64,omitempty"`
	HyperloopIP       *string             `json:"hyperloopIP"`
	LifecycleID       *string             `json:"lifecycleID"`
	CABundle          *string             `json:"caBundle"`
	BrokerCA          string              `json:"brokerCA,omitempty"`
	BrokerEnvVars     map[string]string   `json:"brokerEnvVars,omitempty"`
	GuestNetwork      *guestNetworkConfig `json:"guestNetwork,omitempty"`
}

func (s *Server) handleInit(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	w.Header().Set("Cache-Control", "no-store")

	if err := s.initLock.Acquire(r.Context()); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer s.initLock.Release()

	// POST /init is strictly one-shot once initialized: unauthorized attempts get
	// 401 so rotated/stale tokens cannot reinstall credentials, and repeat calls
	// even with the current token get 409 Conflict.
	if s.initialized.Load() {
		tok := r.Header.Get(accessTokenHeader)
		if !s.tokens.IsSet() || !s.tokens.Equals(tok) {
			writeJSONError(w, http.StatusUnauthorized, "already initialized")
			return
		}
		writeJSONError(w, http.StatusConflict, "already initialized")
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxInitBodyBytes))
	defer wipeBytes(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "init request too large")
		} else {
			writeJSONError(w, http.StatusBadRequest, "invalid init request")
		}
		return
	}

	// Unlike versioned bootstrap endpoints, /init must tolerate optional
	// fields sent by newer workers during rolling upgrades.
	var req initRequest
	if len(bytes.TrimSpace(body)) > 0 && json.Unmarshal(body, &req) != nil {
		writeJSONError(w, http.StatusBadRequest, "malformed init JSON")
		return
	}

	var brokerCAPEM []byte
	if req.BrokerCA != "" {
		var pemErr error
		brokerCAPEM, pemErr = validateBrokerCAPEM(req.BrokerCA)
		if pemErr != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid brokerCA certificate PEM")
			return
		}
		if err := validateBrokerEnvVars(req.BrokerEnvVars); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else if len(req.BrokerEnvVars) > 0 {
		writeJSONError(w, http.StatusBadRequest, "brokerEnvVars requires brokerCA")
		return
	}

	if req.GuestNetwork != nil {
		if err := validateGuestNetworkConfig(req.GuestNetwork); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	seed, ok := decodeEntropySeed(req.EntropySeedBase64)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid entropy seed")
		return
	}
	if len(seed) > 0 {
		err := s.injectEntropy(seed)
		wipeBytes(seed)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed injecting guest entropy")
			return
		}
	}

	if req.GuestNetwork != nil {
		if err := s.applyGuestNetwork(r.Context(), req.GuestNetwork); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed applying guest network")
			return
		}
	}

	if req.Timestamp != nil && *req.Timestamp != "" {
		if ts, err := time.Parse(time.RFC3339Nano, *req.Timestamp); err == nil {
			_ = s.setWallClock(ts.UnixNano()) // Preserve best-effort /init timestamp handling.
		}
	}

	s.defaultsMu.Lock()
	// Classic workers unconditionally send user and /home/user. An OCI
	// guest owns those defaults; explicit per-request users and cwd still win.
	if s.cfg.DefaultUser == "" && req.DefaultUser != nil && *req.DefaultUser != "" {
		s.defUser = *req.DefaultUser
	}
	if s.cfg.DefaultWorkdir == "" && req.DefaultWorkdir != nil && *req.DefaultWorkdir != "" {
		s.defWorkdir = *req.DefaultWorkdir
	}
	for k, v := range req.EnvVars {
		if !oci.IsProtectedEnv(k) {
			s.defEnvs[k] = v
		}
	}
	s.defaultsMu.Unlock()

	if len(brokerCAPEM) > 0 {
		if err := s.installBrokerCA(brokerCAPEM, req.BrokerEnvVars); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed installing broker CA")
			return
		}
	}

	if req.AccessToken != nil && *req.AccessToken != "" {
		s.tokens.Set([]byte(*req.AccessToken))
	}

	s.initialized.Store(true)

	w.Header().Set("X-Envd-Version", s.cfg.Version)
	w.Header().Set("X-Envd-Process-Env-Mode", "explicit-v1")
	w.Header().Set("X-Envd-Storage-Bootstrap", "transaction-v1")
	if req.GuestNetwork != nil {
		w.Header().Set("X-Envd-Guest-Network", "applied-v1")
	}
	if s.tokens.IsSet() {
		w.Header().Set("X-Envd-Init-Ready", "ready-v1")
	}
	w.WriteHeader(http.StatusNoContent)
}

type runtimeSyncRequest struct {
	TimestampUnixNano int64  `json:"timestampUnixNano"`
	EntropySeedBase64 string `json:"entropySeedBase64"`
	RotateIdentity    bool   `json:"rotateIdentity"`
}

func decodeStrictJSON(body []byte, dst any) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}

func decodeEntropySeed(encoded string) ([]byte, bool) {
	if encoded == "" {
		return nil, true
	}
	seed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(seed) > maxEntropySeedBytes {
		wipeBytes(seed) // DecodeString may return partial data on failure.
		return nil, false
	}
	return seed, true
}

func (s *Server) handleRuntimeSync(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	w.Header().Set("Cache-Control", "no-store")

	authorized := func() bool {
		return s.initialized.Load() && s.tokens.IsSet() && s.authorizeHTTP(r, "")
	}
	if !authorized() {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRuntimeSyncBodyBytes))
	defer wipeBytes(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "runtime sync request too large")
		} else {
			writeJSONError(w, http.StatusBadRequest, "invalid runtime sync request")
		}
		return
	}

	var req *runtimeSyncRequest
	if !decodeStrictJSON(body, &req) || req == nil || req.TimestampUnixNano < 0 {
		writeJSONError(w, http.StatusBadRequest, "invalid runtime sync request")
		return
	}
	seed, ok := decodeEntropySeed(req.EntropySeedBase64)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid entropy seed")
		return
	}
	defer wipeBytes(seed)

	// Serialize identity replacement and recheck credentials after reading the body:
	// /identity/rotate may have invalidated the token in the meantime.
	if err := s.initLock.Acquire(r.Context()); err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "runtime sync lock unavailable")
		return
	}
	defer s.initLock.Release()
	if !authorized() {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}

	if err := s.applyRuntimeSync(req, seed); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Both bootstrap endpoints call this under initLock with a validated seed.
func (s *Server) applyRuntimeSync(req *runtimeSyncRequest, seed []byte) error {
	if syncRuntime := s.cfg.RuntimeSync; syncRuntime != nil {
		if err := syncRuntime(req.TimestampUnixNano, seed, req.RotateIdentity); err != nil {
			return errors.New("failed syncing guest runtime")
		}
	} else {
		if req.TimestampUnixNano > 0 {
			if err := s.setWallClock(req.TimestampUnixNano); err != nil {
				return errors.New("failed setting guest clock")
			}
		}
		if len(seed) > 0 {
			if err := s.injectEntropy(seed); err != nil {
				return errors.New("failed injecting guest entropy")
			}
		}
		if req.RotateIdentity {
			if err := s.rotateGuestIdentity(); err != nil {
				return errors.New("failed rotating guest identity")
			}
		}
	}
	// Only restores reseed the frozen guest. The original VM thaws without
	// this step, so it must never run the clone's hook.
	if hook := s.restoreHook.Load(); hook != nil && len(seed) != 0 {
		hook.synced.Store(true)
	}
	return nil
}

func (s *Server) handleIdentityRotate(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	w.Header().Set("Cache-Control", "no-store")

	previous := r.Header.Get(accessTokenHeader)
	if previous == "" || !s.tokens.IsSet() || !s.tokens.Equals(previous) {
		writeJSONError(w, http.StatusUnauthorized, "invalid current access token")
		return
	}
	if !s.cfg.IsNotFC {
		writeJSONError(w, http.StatusConflict, "credential rotation requires non-Firecracker mode")
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRotationBodyBytes))
	defer wipeBytes(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "rotation request body too large")
		} else {
			writeJSONError(w, http.StatusBadRequest, "invalid rotation request")
		}
		return
	}

	var req struct {
		AccessToken *string `json:"accessToken"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid replacement access token")
		return
	}
	var trailing any
	if dec.Decode(&trailing) != io.EOF || req.AccessToken == nil || *req.AccessToken == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid replacement access token")
		return
	}
	replacement := []byte(*req.AccessToken)
	defer wipeBytes(replacement)

	if err := s.initLock.Acquire(r.Context()); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer s.initLock.Release()

	if !s.tokens.IsSet() || !s.tokens.Equals(previous) {
		writeJSONError(w, http.StatusUnauthorized, "invalid current access token")
		return
	}
	if s.tokens.Equals(string(replacement)) {
		writeJSONError(w, http.StatusBadRequest, "replacement must differ from the current access token")
		return
	}

	s.tokens.Set(replacement)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleFreeze(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.authorizeHTTP(r, "") {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	q := r.URL.Query()
	mode := q.Get("mode")
	if mode != "" && mode != "legacy" && mode != "hierarchy" {
		writeJSONError(w, http.StatusBadRequest, "invalid freeze mode")
		return
	}
	maxCgroups := 0
	if raw := q.Get("maxCgroups"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid maxCgroups")
			return
		}
		maxCgroups = v
	}
	var maxWait time.Duration
	hasWait := false
	if raw := q.Get("maxWaitMs"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid maxWaitMs")
			return
		}
		if v > 0 {
			maxWait = time.Duration(v) * time.Millisecond
			hasWait = true
		}
	}

	res, err := s.cgroups.Freeze(r.Context(), mode, maxCgroups, maxWait)
	if err != nil {
		if errors.Is(err, errFreezeLockHeld) {
			writeJSONError(w, http.StatusServiceUnavailable, "freeze lock is held by another operation")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "freeze failed")
		return
	}
	if !hasWait {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleUnfreeze(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// Serialize a separate thaw with inline bootstrap and authenticate only
	// after acquiring the lock: a queued request can carry the old token.
	if err := s.initLock.Acquire(r.Context()); err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "unfreeze lock unavailable")
		return
	}
	defer s.initLock.Release()
	if !s.authorizeHTTP(r, "") {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	if s.unfreezeGuest(w, r) {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) unfreezeGuest(w http.ResponseWriter, r *http.Request) bool {
	if err := s.cgroups.Unfreeze(r.Context()); err != nil {
		if errors.Is(err, errFreezeLockHeld) {
			writeJSONError(w, http.StatusServiceUnavailable, "freeze lock is held by another operation")
			return false
		}
		writeJSONError(w, http.StatusInternalServerError, "unfreeze failed")
		return false
	}
	if hook := s.restoreHook.Swap(nil); hook != nil && hook.synced.Load() {
		if err := s.runRestoreHook(r.Context(), hook); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "afterRestore hook failed")
			return false
		}
	}
	return true
}

func (s *Server) handleFSFreeze(w http.ResponseWriter, r *http.Request, freeze bool) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.authorizeHTTP(r, "") {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	if !s.cgroups.mu.TryLock() {
		writeJSONError(w, http.StatusServiceUnavailable, "freeze lock is held by another operation")
		return
	}
	defer s.cgroups.mu.Unlock()

	const (
		ioctlFIFREEZE = 0xC0045877
		ioctlFITHAW   = 0xC0045878
	)
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "cannot open root filesystem")
		return
	}
	defer unix.Close(fd)

	req := uint(ioctlFITHAW)
	if freeze {
		req = ioctlFIFREEZE
	}
	if err := unix.IoctlSetInt(fd, req, 0); err != nil {
		// FIFREEZE returns EBUSY when already frozen; FITHAW returns EINVAL when already thawed.
		if (freeze && errors.Is(err, unix.EBUSY)) || (!freeze && errors.Is(err, unix.EINVAL)) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "filesystem freeze/thaw ioctl failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleCollapse(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.authorizeHTTP(r, "") {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{
		"regions":     0,
		"chunks":      0,
		"collapsed":   0,
		"alreadyHuge": 0,
		"skipped":     0,
		"elapsedMs":   0,
	})
}

func (s *Server) handleWorkspaceCheckpoints(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.authorizeHTTP(r, "") {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}

	suffix := strings.TrimPrefix(r.URL.EscapedPath(), workspaceCheckpointsPath)
	name, restore := strings.CutSuffix(strings.TrimPrefix(suffix, "/"), "/restore")
	var allow string
	switch {
	case suffix == "":
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			allow = "GET, POST"
		}
	case strings.Contains(name, "/"):
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	case restore:
		if r.Method != http.MethodPost {
			allow = http.MethodPost
		}
	case r.Method != http.MethodDelete:
		allow = http.MethodDelete
	}
	if allow != "" {
		w.Header().Set("Allow", allow)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var root string
	create := suffix == "" && r.Method == http.MethodPost
	if create {
		var ok bool
		name, root, ok = readCheckpointRequest(w, r)
		if !ok {
			return
		}
	} else {
		root = r.URL.Query().Get("rootPath")
		name, _ = url.PathUnescape(name) // EscapedPath always supplies valid escapes.
	}
	c, err := s.workspaceCheckpointer(root)
	if errors.Is(err, errInvalidCheckpointRoot) {
		writeJSONError(w, http.StatusBadRequest, "invalid rootPath")
		return
	}
	if errors.Is(err, errCheckpointRootLimit) {
		writeJSONError(w, http.StatusTooManyRequests, "too many checkpoint roots")
		return
	}
	if err != nil {
		checkpointResponse(w, http.StatusInternalServerError, nil, err)
		return
	}
	switch {
	case create:
		snapshot, err := c.Create(name)
		checkpointResponse(w, http.StatusCreated, snapshot, err)
	case suffix == "":
		c.ListWorkspaceCheckpoints(w, r)
	case restore:
		checkpointResponse(w, http.StatusNoContent, nil, c.Restore(name))
	default:
		checkpointResponse(w, http.StatusNoContent, nil, c.Delete(name))
	}
}

func (s *Server) handleGetEnvs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.authorizeHTTP(r, "") {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	writeJSON(w, http.StatusOK, s.copyDefaultEnvs())
}

func (s *Server) handleGetMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.authorizeHTTP(r, "") {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	writeJSON(w, http.StatusOK, s.metrics.Collect())
}

// ---- JSON response helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Message string `json:"message"`
		Code    int    `json:"code"`
	}{
		Message: msg,
		Code:    status,
	})
}
