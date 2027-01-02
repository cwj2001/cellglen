package server

import (
	"bytes"
	"cmp"
	"container/list"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/oci"
	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/sync/singleflight"
)

var identifier = regexp.MustCompile(`^(?:[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}|tpl-[0-9a-f]{64})$`)
var environmentKey = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,127}$`)

// sandboxGateway receives execution and optional managed-template authority.
// Administrative cluster policy and the database handle stay on Server.
type sandboxGateway struct {
	cfg              Config
	router           *executionRouter
	dataHandler      atomic.Pointer[datagateway.Handler]
	runtime          atomic.Pointer[controllerRuntime]
	checkpoints      *checkpointstore.Store
	templateBuilds   *templatebuild.Manager
	templateMetadata templatebuild.MetadataReader

	managedNamesMu     sync.RWMutex
	managedNamesSeq    uint64
	managedNames       map[string]*cachedTemplate
	managedNameFlights map[string]*managedNameFlight

	ociRefsCache      map[ociLookup]ociRefEntry // guarded by managedNamesMu, as are order, counters and flights
	ociRefsOrder      list.List
	ociRefsGen        uint64
	ociRefSeq         uint64
	ociPullActive     map[ociLookup]int
	ociReadFlights    map[ociLookup]*ociReadFlight
	ociRefLookupGroup singleflight.Group
	ociImportGroup    singleflight.Group
	cacheTemplates    bool
	bindings          map[string]core.Storage
	secrets           *secretVault
	apiKeyHash        [32]byte
	prevAPIKeyHash    [32]byte
	hasPrevAPIKey     bool
	spawnKeys         *spawnCapabilityKeys
	spawnQuota        SpawnQuotaStore
	wakeGroup         singleflight.Group
	wakeBaseCtx       context.Context // server lifecycle, including wake operations and reloads
	prewarms          prewarmTracker
	writeGuard        controllerWriteGuard
	metadataGuard     controllerWriteGuard
	day2              *Day2OpsHandler
	retryBudget       RetryBudget
	creating          atomic.Int64
	idempotency       idempotencyStore
	eventSink         *observability.AsyncEventSink
	otlp              *observability.OTLPExporter
	meterMu           sync.Mutex
	metering          sync.WaitGroup
	red               observability.REDMetrics

	rewindTransportsMu     sync.Mutex
	rewindTransports       map[string]*rewindNodeTransport
	rewindTransportsClosed bool
}
type Server struct {
	*sandboxGateway
	policy            *clusterPolicy
	localResources    io.Closer
	ownedOCIClient    *oci.Client
	cancel            context.CancelFunc
	observeDone       chan struct{}
	background        sync.WaitGroup
	publicationMu     sync.Mutex
	policyPublication *store.ConfigurationPublication
	policyDone        chan struct{}
	failover          *NodeFailoverController
	failoverDone      chan struct{}
	failoverLeases    io.Closer
	registryAPI       *NodeRegistryAPI
	directory         *NodeDirectoryWatcher
	handler           http.Handler
	routeHandler      http.Handler
	identityStream    identityStream
	policyStream      policyStream
	closeOnce         sync.Once
	closeErr          error
	shuttingDown      atomic.Bool
	tcpListenerFailed atomic.Bool
	fatalErr          chan error
	diagnosticSlots   chan struct{}
	metricsAuth       observability.PrometheusAuth
	volumes           *volumeAPI
}

func New(ctx context.Context, cfg Config) (_ *Server, err error) {
	cfg, err = NormalizeConfigFields(cfg)
	if err != nil {
		return nil, err
	}
	cfg.TemplateAliases = maps.Clone(cfg.TemplateAliases)
	var certExpiry time.Time
	if cfg.TLS != nil {
		if err := cfg.BindControllerTLS(); err != nil {
			return nil, err
		}
		if _, err = nodeagent.ClientTLS(*cfg.TLS, cfg.ControllerIdentity); err != nil {
			return nil, err
		}
		listener, err := nodeagent.ServerTLS(*cfg.TLS)
		if err != nil {
			return nil, err
		}
		if cfg.hot == nil {
			leaf, err := listener.GetCertificate(nil)
			if err != nil {
				return nil, err
			}
			certExpiry = leaf.Leaf.NotAfter
		}
	}
	s := &Server{
		sandboxGateway: &sandboxGateway{cfg: cfg, bindings: make(map[string]core.Storage, len(cfg.StorageBindings))},
		observeDone:    make(chan struct{}),
		fatalErr:       make(chan error, 1),
	}
	if s.spawnKeys, err = loadSpawnCapabilityKeys(cfg.SpawnCapabilityKeyFile, cfg.PreviousSpawnCapabilityKeyFile); err != nil {
		return nil, err
	}
	s.idempotency.boundTTL = boundIdempotencyRetention(cfg.Worker.OperationTimeoutSeconds)
	pgMaxOpenConns, _ := cfg.postgresPool()
	if s.writeGuard, s.metadataGuard, err = guards(cfg.WriteGuard, pgMaxOpenConns); err != nil {
		return nil, fmt.Errorf("writeGuard: %w", err)
	}
	s.idempotency.guardFn = func() controllerWriteGuard { return s.currentWriteGuard(true) }
	s.idempotency.onShed = func() { s.red.IncRejection(string(observability.RejectWriteGuard)) }
	if cfg.CheckpointStore != nil {
		s.checkpoints, err = checkpointstore.Open(*cfg.CheckpointStore)
		if err != nil {
			return nil, fmt.Errorf("checkpoint store configuration: %w", err)
		}
	}
	if cfg.hot == nil {
		s.red.SetCertNotAfter(certExpiry)
		if err := s.metricsAuth.Reload(cfg.MetricsAPIKeySHA256, cfg.MetricsTokenFile); err != nil {
			return nil, err
		}
		// Field normalization has already validated the complete digests.
		_, _ = hex.Decode(s.apiKeyHash[:], []byte(cfg.APIKeySHA256))
		if cfg.PreviousAPIKeySHA256 != "" {
			_, _ = hex.Decode(s.prevAPIKeyHash[:], []byte(cfg.PreviousAPIKeySHA256))
			s.hasPrevAPIKey = true
		}
	}
	for _, binding := range cfg.StorageBindings {
		s.bindings[binding.ID] = binding.Storage
	}
	s.policy, err = openClusterPolicy(ctx, cfg)
	if err != nil {
		return nil, err
	}
	var tcpListener net.Listener
	defer func() {
		if err != nil {
			err = s.rollbackStartup(err, tcpListener)
		}
	}()
	sharedPG := s.policy.db.PostgresDB()
	defaultStatementTimeoutInjected := s.policy.db.DefaultStatementTimeoutInjected()
	if s.spawnKeys != nil {
		if s.spawnQuota, err = newSpawnQuotaStore(ctx, sharedPG, defaultStatementTimeoutInjected); err != nil {
			return nil, fmt.Errorf("initialize spawn quotas: %w", err)
		}
	}
	if s.otlp, err = cfg.OTLP.Open("cellglen-server"); err != nil {
		return nil, err
	}
	s.initDataHandler()
	if s.eventSink, err = cfg.EventSink.open(); err != nil {
		return nil, err
	}
	if cfg.NodeFailover != nil {
		s.failover, err = s.newNodeFailover(ctx, *cfg.NodeFailover)
		if err != nil {
			return nil, err
		}
	}
	if err = withStartupQueryTimeout(ctx, s.initTemplateCache); err != nil {
		return nil, fmt.Errorf("read managed templates: %w", err)
	}
	if err = withStartupQueryTimeout(ctx, func(queryCtx context.Context) error {
		var err error
		s.secrets, err = openSecretVaultWithDB(queryCtx, cfg, s.policy.db)
		return err
	}); err != nil {
		return nil, err
	}
	if sharedPG != nil {
		if err = s.idempotency.initPostgres(ctx, sharedPG, defaultStatementTimeoutInjected); err != nil {
			return nil, fmt.Errorf("initialize create idempotency: %w", err)
		}
	}
	if s.volumes, err = openVolumes(ctx, &cfg, s.policy.db); err == nil {
		err = withStartupQueryTimeout(ctx, s.configureExecution)
	}
	if err == nil {
		err = s.configureNodeRegistry(ctx)
	}
	if err == nil && cfg.StreamSigningKeyFile != "" {
		err = withStartupQueryTimeout(ctx, func(queryCtx context.Context) error {
			return s.refreshIdentity(queryCtx, &cfg)
		})
	}
	if err == nil {
		s.day2, err = s.newDay2Ops(ctx)
		if err == nil {
			s.day2.trace = s.traceHandler
			s.day2.cfg.ListSandboxes = s.listDrainTargets
			s.day2.cfg.Evictor.cfg.Backend = startupDrainBackend{NodeAgentDrainBackend{ResolveNode: s.router.drainingOwner}}
		}
	}
	if err == nil && cfg.TemplateBuild != nil && cfg.TemplateBuild.Enabled {
		if cfg.OCIImageResolver == nil {
			err = s.initOCIResolver(*cfg.TemplateBuild)
		}
		if err == nil {
			s.templateBuilds, err = templatebuild.NewManager(*cfg.TemplateBuild, s.policy.db, s.syncTemplateToCluster, s.removeTemplateFromCluster)
		}
	}
	if err == nil {
		s.routeHandler = s.routes()
		s.handler = s.WithHealthProbes(s.otlp.HTTPHandler(s.routeHandler, true))
		err = withStartupQueryTimeout(ctx, s.initPolicyStream)
	}
	var tcpConfig tcpTLSConfig
	if err == nil {
		tcpListener, tcpConfig, err = s.openTCPTLSListener()
	}
	if err != nil {
		return nil, err
	}
	loopCtx, cancel := context.WithCancel(ctx)
	if err := s.startCheckpointGC(loopCtx); err != nil {
		cancel()
		return nil, err
	}
	s.cancel = cancel
	s.wakeBaseCtx = loopCtx
	if sharedPG != nil {
		s.background.Go(func() { s.idempotency.runReaper(loopCtx) })
	}
	s.background.Go(func() { s.runPolicyStream(loopCtx) })
	if s.identityStream.current.Load() != nil {
		s.background.Go(func() { s.watchIdentity(loopCtx) })
	}
	if tcpListener != nil {
		s.background.Go(func() { s.runTCPTLSListener(loopCtx, tcpListener, tcpConfig) })
	}
	s.startManagedTemplateCatchup(loopCtx)
	go s.observeNodes(loopCtx)
	s.background.Go(func() { s.refreshManagedTemplates(loopCtx) })
	if s.volumes != nil {
		s.background.Go(func() { s.volumes.manager.RunLeaseCleanup(loopCtx) })
		s.background.Go(func() { s.volumes.manager.RunObjectSweep(loopCtx) })
	}
	s.startPolicyReconciliation(loopCtx)
	if s.directory != nil {
		s.directory.Start(loopCtx)
	}
	s.startNodeFailover(loopCtx)
	return s, nil
}

func (s *Server) rollbackStartup(startupErr error, tcpListener net.Listener) error {
	s.identityStream.close()
	var cleanupErr error
	if tcpListener != nil {
		cleanupErr = tcpListener.Close()
	}
	if s.templateBuilds != nil {
		cleanupErr = errors.Join(cleanupErr, s.templateBuilds.Close())
	}
	if s.ownedOCIClient != nil {
		cleanupErr = errors.Join(cleanupErr, s.ownedOCIClient.Close())
	}
	cleanupErr = errors.Join(cleanupErr, s.closeExecution())
	if s.volumes != nil {
		cleanupErr = errors.Join(cleanupErr, s.volumes.store.Close())
	}
	cleanupErr = errors.Join(cleanupErr, s.secrets.Close())
	if s.failoverLeases != nil {
		cleanupErr = errors.Join(cleanupErr, s.failoverLeases.Close())
	}
	cleanupErr = errors.Join(cleanupErr, s.closeTelemetry(), s.policy.Close())
	return joinStartupRollback(startupErr, cleanupErr)
}

// Startup errors are printed by the CLI. Keep close errors in the chain for
// callers, but leave native and storage details out of the diagnostic.
type startupRollbackError struct {
	startup, cleanup error
}

func (e startupRollbackError) Error() string {
	return e.startup.Error() + "\ncontroller startup rollback did not complete cleanly"
}

func (e startupRollbackError) Unwrap() []error { return []error{e.startup, e.cleanup} }

func joinStartupRollback(startupErr, cleanupErr error) error {
	if cleanupErr == nil {
		return startupErr
	}
	if prior, ok := startupErr.(startupRollbackError); ok {
		return startupRollbackError{startup: prior.startup, cleanup: errors.Join(prior.cleanup, cleanupErr)}
	}
	return startupRollbackError{startup: startupErr, cleanup: cleanupErr}
}

func withStartupQueryTimeout(ctx context.Context, query func(context.Context) error) error {
	queryCtx, cancel := context.WithTimeout(ctx, store.DefaultStartupQueryTimeout)
	defer cancel()
	return query(queryCtx)
}

func (s *Server) routes() http.Handler {
	s.red.SetEventSink(s.eventSink)
	mux := http.NewServeMux()
	create := s.createAPI()
	mux.HandleFunc("POST /v2/sandboxes", create)
	mux.HandleFunc("POST /sandboxes", create)
	s.registerBatchRoute(mux, create)
	mux.HandleFunc("POST /v1/create-intents", s.sandboxWriteAPI(observability.OpCreate, s.postCreateIntent))
	mux.HandleFunc("GET /v1/create-intents/{descriptor}", s.api(s.getCreateIntent))
	mux.HandleFunc("POST /v2/sandboxes/{id}/connect", s.api(s.connect))
	mux.HandleFunc("POST /sandboxes/{id}/connect", s.api(s.connect))
	mux.HandleFunc("POST /sandboxes/{id}/resume", s.api(s.e2bResume))
	mux.HandleFunc("POST /v2/sandboxes/{id}/tcp-endpoint", s.mintTCPEndpoint)
	mux.HandleFunc("POST /v2/sandboxes/{id}/ports/{port}/token", s.mintPortToken)
	mux.HandleFunc("POST /v2/sandboxes/{id}/prewarm", s.managementInput(s.prewarm))
	mux.HandleFunc("POST /v2/sandboxes/{id}/spawn-capability", s.api(s.mintSpawnCapability))
	mux.HandleFunc("POST /sandboxes/{id}/timeout", s.spawnOrAPI(s.setTimeout))
	mux.HandleFunc("POST /v2/sandboxes/{id}/timeout", s.spawnOrAPI(s.setTimeout))
	mux.HandleFunc("GET /sandboxes/{id}", s.spawnOrAPI(s.info))
	mux.HandleFunc("GET /v2/sandboxes/{id}", s.spawnOrAPI(s.info))
	mux.HandleFunc("GET /sandboxes/metrics", s.api(s.e2bBatchMetrics))
	mux.HandleFunc("GET /sandboxes/{id}/metrics", s.api(s.e2bMetrics))
	mux.HandleFunc("POST /sandboxes/{id}/pause", s.api(s.measure(observability.OpHibernate, s.e2bPause)))
	mux.HandleFunc("POST /sandboxes/{id}/snapshots", s.api(s.e2bCreateSnapshot))
	mux.HandleFunc("POST /sandboxes/{id}/fork", s.sandboxWriteAPI(observability.OpCreate, s.e2bFork))
	mux.HandleFunc("GET /snapshots", s.api(s.e2bListSnapshots))
	mux.HandleFunc("GET /v2/templates", s.api(s.e2bTemplates))
	s.registerTemplateV3Routes(mux)
	mux.HandleFunc("GET /templates/aliases/{alias}", s.api(s.e2bTemplateAlias))
	mux.HandleFunc("DELETE /templates/{templateID}", s.api(s.e2bDeleteTemplateOrSnapshot))
	mux.HandleFunc("PUT /sandboxes/{id}/network", s.api(s.e2bUpdateNetwork))
	mux.HandleFunc("POST /secrets", s.writeAPI(s.e2bCreateSecret))
	mux.HandleFunc("GET /secrets", s.api(s.e2bListSecrets))
	mux.HandleFunc("GET /secrets/{secretID}", s.api(s.e2bGetSecret))
	mux.HandleFunc("POST /internal/admin/secrets/rewrap", s.writeAPI(s.rewrapSecrets))
	mux.HandleFunc("POST /secrets/{secretID}", s.writeAPI(s.e2bUpdateSecret))
	mux.HandleFunc("DELETE /secrets/{secretID}", s.writeAPI(s.e2bDeleteSecret))
	mux.HandleFunc("DELETE /sandboxes/{id}", s.spawnOrAPI(s.measure(observability.OpDelete, s.kill)))
	mux.HandleFunc("DELETE /v2/sandboxes/{id}", s.spawnOrAPI(s.measure(observability.OpDelete, s.kill)))
	mux.HandleFunc("GET /sandboxes", s.spawnOrAPI(s.list))
	mux.HandleFunc("GET /v2/sandboxes", s.spawnOrAPI(s.list))
	mux.HandleFunc("GET /v1/templates", s.api(s.templates))
	mux.HandleFunc("POST /v1/sandboxes/{id}/snapshots", s.api(s.capture))
	mux.HandleFunc("GET /v1/snapshots/{id}", s.api(s.snapshotInfo))
	mux.HandleFunc("DELETE /v1/snapshots/{id}", s.api(s.deleteSnapshot))
	mux.HandleFunc("POST /v1/snapshots/{id}/restore", s.sandboxWriteAPI(observability.OpRestore, s.restore))
	mux.HandleFunc("POST /v1/sandboxes/{id}/suspend", s.api(s.measure(observability.OpHibernate, s.suspend)))
	mux.HandleFunc("POST /v1/sandboxes/{id}/resume", s.api(s.measure(observability.OpRestore, s.resume)))
	s.registerCheckpointRoutes(mux)
	s.registerCheckpointCleanupRoutes(mux)
	s.registerRewindRoutes(mux)
	s.registerVolumeRoutes(mux)
	s.registerDiagnosticRoutes(mux)
	s.registerStreamRoutes(mux)
	mux.HandleFunc("POST /internal/broker/v1/credentials/resolve", s.managementInput(s.resolveStreamCredential))
	if s.day2 != nil {
		s.day2.RegisterRoutes(mux, s.api, s.drainWriteAPI)
	}
	mux.HandleFunc("POST /v1/sandboxes/{id}/storage/refresh", s.api(s.refreshStorage))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /readyz", s.readyz)
	mux.HandleFunc("POST /internal/nodes/heartbeat", s.managementInput(s.heartbeat))
	mux.HandleFunc("GET /internal/nodes", s.adminNodes)
	mux.HandleFunc("POST /internal/admin/publish-config", s.managementInput(s.publishConfig))
	if s.registryAPI != nil {
		s.registryAPI.RegisterRoutes(mux)
	}
	mux.HandleFunc("GET /internal/nodes/{id}/sandboxes", s.adminNodeSandboxes)
	mux.HandleFunc("GET /internal/nodes/{id}/policy", s.adminNodePolicy)
	mux.HandleFunc("POST /internal/nodes/{id}/policy", s.managementInput(s.adminNodePolicyUpdate))
	mux.HandleFunc("POST /internal/nodes/{id}/drain", s.managementInput(s.traceHandler("node.drain", s.adminNodeState)))
	mux.HandleFunc("POST /internal/nodes/{id}/ready", s.managementInput(s.adminNodeState))
	mux.HandleFunc("GET /internal/node-policy-actions/{actionID}", s.adminNodePolicyAction)
	// Explicit 501 for known E2B endpoints intentionally deferred past v0.1.0.
	for _, unimpl := range []string{
		"/volumes", "/volumes/", "/volumecontent/",
		"/teams", "/teams/",
	} {
		mux.HandleFunc(unimpl, s.api(s.notImplemented))
	}
	mux.HandleFunc("/", s.unmatched)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.isDataRequest(r) && (!s.isPrewarmRequest(r) || guestproxy.IsTCPTunnelUpgrade(r)) {
			s.proxy(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if current := s.runtime.Load(); current != nil && current.handler != nil {
		current.handler.ServeHTTP(w, r)
		return
	}
	s.handler.ServeHTTP(w, r)
}

// FatalErr receives the first fatal runtime error from the controller.
func (s *Server) FatalErr() <-chan error { return s.fatalErr }

// BeginShutdown withdraws readiness without closing the listener or cutting
// off requests while the load balancer propagates endpoint removal.
func (s *Server) BeginShutdown() { s.shuttingDown.Store(true) }
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		var err error
		s.BeginShutdown()
		s.meterMu.Lock()
		s.cancel()
		s.meterMu.Unlock()
		s.metering.Wait()
		if s.failoverDone != nil {
			<-s.failoverDone
		}
		if s.failoverLeases != nil {
			err = s.failoverLeases.Close()
		}
		if s.directory != nil {
			s.directory.Stop()
		}
		s.closeRewindTransports()
		s.prewarms.close()
		if s.templateBuilds != nil {
			err = errors.Join(err, s.templateBuilds.Close())
		}
		if s.ownedOCIClient != nil {
			err = errors.Join(err, s.ownedOCIClient.Close())
		}
		<-s.observeDone
		s.background.Wait()
		s.identityStream.close()
		if s.policyDone != nil {
			<-s.policyDone
		}
		err = errors.Join(err, s.closeExecution(), s.closeTelemetry())
		if s.secrets != nil {
			err = errors.Join(err, s.secrets.Close())
		}
		if s.volumes != nil {
			err = errors.Join(err, s.volumes.store.Close())
		}
		s.closeErr = errors.Join(err, s.policy.Close())
	})
	return s.closeErr
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}
func retryAfterUnavailable(w http.ResponseWriter, status int) {
	if status == http.StatusServiceUnavailable && w.Header().Get("Retry-After") == "" {
		w.Header().Set("Retry-After", "1")
	}
}

func reject(w http.ResponseWriter, status int, message string) {
	code, hint := rejectionAdvice(status)
	rejectWithHint(w, status, code, message, hint)
}

func rejectionAdvice(status int) (string, string) {
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return "invalid_request", "Check the request fields and supported options."
	case http.StatusUnauthorized:
		return "unauthorized", "Check the credentials for this endpoint."
	case http.StatusForbidden:
		return "forbidden", "Check the caller's role and access policy."
	case http.StatusNotFound:
		return "not_found", "Verify the resource ID and selected cluster."
	case http.StatusGone:
		return "sandbox_failed", guestproxy.TerminalFailureHint
	case http.StatusConflict:
		return "conflict", "Inspect the current resource state before retrying."
	case http.StatusRequestEntityTooLarge:
		return "request_too_large", "Reduce the request size."
	case http.StatusTooManyRequests:
		return "rate_limited", "Reduce concurrency and respect Retry-After."
	case http.StatusNotImplemented:
		return "unsupported", "Check server capabilities and enabled features."
	case http.StatusBadGateway:
		return "bad_gateway", "Check the execution node and inspect the operation outcome before retrying."
	case http.StatusServiceUnavailable:
		return "unavailable", "Check node readiness and capacity. Respect Retry-After before retrying safe requests."
	case http.StatusGatewayTimeout:
		return "gateway_timeout", "Inspect the operation outcome before retrying."
	default:
		return "request_failed", "Check the request and inspect the operation outcome."
	}
}

func rejectWithHint(w http.ResponseWriter, status int, code, message, hint string) {
	retryAfterUnavailable(w, status)
	writeJSON(w, status, map[string]any{"code": status, "message": message, "error_code": code, "hint": hint})
}

// A lookup returns a failed projection with the specific cause; mutation RPCs
// may return only a typed failure refusal, with no instance payload.
func sandboxFailureCode(instance core.Instance, err error) string {
	if instance.State != "failed" && !errors.Is(err, nodeagent.ErrFailed) {
		return ""
	}
	if instance.ErrorCode == "oom_killed" || instance.Exit != nil && instance.Exit.OOMKilled {
		return "sandbox_oom_killed"
	}
	var failure *nodeagent.Error
	if errors.As(err, &failure) && (failure.Code == "oom_killed" || failure.Code == "sandbox_oom_killed") {
		return "sandbox_oom_killed"
	}
	return "sandbox_failed"
}

func sandboxFailureMessage(code string) string {
	if code == "sandbox_oom_killed" {
		return "sandbox was terminated because it ran out of memory"
	}
	return "sandbox failed and is no longer available"
}

func (s *sandboxGateway) rejectIfFailed(w http.ResponseWriter, instance core.Instance, err error) bool {
	code := sandboxFailureCode(instance, err)
	if code == "" {
		return false
	}
	rejectSandboxFailure(w, code)
	return true
}

func rejectSandboxFailure(w http.ResponseWriter, code string) {
	_, hint := rejectionAdvice(http.StatusGone)
	rejectWithHint(w, http.StatusGone, code, sandboxFailureMessage(code), hint)
}
func decode(w http.ResponseWriter, r *http.Request, value any) error {
	return managementjson.Decode(w, r, value, 64<<10)
}
func emptyBody(w http.ResponseWriter, r *http.Request) error {
	if r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	return decode(w, r, &struct{}{})
}
func (s *sandboxGateway) managementInput(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		allowance, _ := managementjson.Allowance(s.cfg.ManagementBodyTimeoutSeconds)
		next(w, managementjson.WithAllowance(r, allowance))
	}
}

const (
	readinessShuttingDown      = "shutting_down"
	readinessTCPListenerFailed = "tcp_listener_failed"
)

func (s *Server) readiness() readinessStatus {
	if s.shuttingDown.Load() {
		return readinessStatus{Reason: readinessShuttingDown}
	}
	if s.tcpListenerFailed.Load() {
		return readinessStatus{Reason: readinessTCPListenerFailed}
	}
	return s.router.readiness()
}

func (s *Server) readyz(w http.ResponseWriter, _ *http.Request) {
	status := s.readiness()
	code := http.StatusOK
	if !status.Ready {
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, status)
}

func (s *sandboxGateway) validAPIKey(values []string) bool {
	if s.cfg.hot != nil {
		return s.cfg.hot.ValidAPIKey(values)
	}
	if len(values) != 1 || values[0] == "" {
		return false
	}
	digest := sha256.Sum256([]byte(values[0]))
	return subtle.ConstantTimeCompare(digest[:], s.apiKeyHash[:]) == 1 ||
		s.hasPrevAPIKey && subtle.ConstantTimeCompare(digest[:], s.prevAPIKeyHash[:]) == 1
}

func (s *sandboxGateway) api(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var entered time.Time
		if s.liveConfig().PhaseTrace && r.Header.Get(phaseTraceHeader) == "1" {
			entered = time.Now()
		}
		if !s.validAPIKey(r.Header.Values("X-API-KEY")) {
			reject(w, 401, "invalid API key")
			return
		}
		observability.MarkTraceAuthorized(r.Context())
		r = r.WithContext(context.WithValue(r.Context(), authPrincipalKey{}, principalAdmin{}))
		if !entered.IsZero() {
			r = withTraceEntry(r, entered)
		}
		s.managementInput(next)(w, r)
	}
}

func (s *sandboxGateway) writeAPI(next http.HandlerFunc) http.HandlerFunc {
	return s.api(s.guardWrite(true, next))
}

// Idempotent creates replay the captured status and body, not transient headers.
type keyedCreateWriter struct{ http.ResponseWriter }

func (w keyedCreateWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w keyedCreateWriter) WriteHeader(status int) {
	retryAfterUnavailable(w, status)
	w.ResponseWriter.WriteHeader(status)
}

func (s *sandboxGateway) createAPI() http.HandlerFunc {
	// Only the idempotency owner starts a sandbox. Resolve the create
	// limit per request so policy reloads apply without rebuilding routes.
	create := func(w http.ResponseWriter, r *http.Request) {
		if s.liveConfig().MaxConcurrentCreates > 0 {
			s.createGuard(w, r)
			return
		}
		s.create(w, r)
	}
	write := s.guardWrite(false, s.withCreateIdempotency(create))
	dbFree := s.withCreateIdempotency(s.createGuard)
	return s.spawnOrAPI(s.measure(observability.OpCreate, func(w http.ResponseWriter, r *http.Request) {
		if _, keyed := r.Header["Idempotency-Key"]; keyed {
			w = keyedCreateWriter{w}
		}
		// Adaptive AIMD samples only PostgreSQL claim INSERTs, never VM
		// startup or duplicate polling. Keep static and fixed windows intact.
		if isAdaptiveAIMD(s.liveConfig().WriteGuard) {
			dbFree(w, r)
			return
		}
		write(w, r)
	}))
}

func (s *sandboxGateway) acquireCreateSlot(w http.ResponseWriter) bool {
	limit := s.liveConfig().MaxConcurrentCreates
	if limit == 0 {
		limit = s.router.createLimit()
	}
	if s.creating.Add(1) > int64(limit) {
		s.creating.Add(-1)
		s.rejectCapacity(w, "too many in-flight creation requests")
		return false
	}
	return true
}

func (s *sandboxGateway) createGuard(w http.ResponseWriter, r *http.Request) {
	if !s.acquireCreateSlot(w) {
		return
	}
	defer s.creating.Add(-1)
	s.create(w, r)
}

func (s *sandboxGateway) sandboxWriteAPI(op observability.Operation, next http.HandlerFunc) http.HandlerFunc {
	if op == observability.OpCreate {
		create := next
		next = func(w http.ResponseWriter, r *http.Request) {
			// Both fork routes meter only surviving children after the
			// aggregate outcome is known. Remote agents own separate sinks.
			if sink := s.currentSink(); sink != nil && r.PathValue("id") != "" {
				r = r.WithContext(nodeagent.WithForkEventSink(r.Context(), sink))
			}
			create(w, r)
		}
	}
	return s.api(s.measure(op, s.guardWrite(false, next)))
}

func (s *sandboxGateway) currentWriteGuard(metadata bool) controllerWriteGuard {
	write, meta := s.writeGuard, s.metadataGuard
	if live := s.runtime.Load(); live != nil {
		write, meta = live.writes, live.metadata
	}
	if metadata {
		return meta
	}
	return write
}

func (s *sandboxGateway) guardWrite(metadata bool, next http.HandlerFunc) http.HandlerFunc {
	onShed := func() { s.red.IncRejection(string(observability.RejectWriteGuard)) }
	return func(w http.ResponseWriter, r *http.Request) {
		write := s.currentWriteGuard(metadata)
		if write == nil {
			next(w, r)
			return
		}
		write.wrapWriteHandler(next, onShed)(w, r)
	}
}

func newSecret(prefix string, n int) (string, error) {
	value := make([]byte, n)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(value), nil
}

const retiredLifecycleHooksMetadata = "cellglen.lifecycleHooks"
const qosExceedsPolicy = "qos_exceeds_policy"

func mapsValid(values map[string]string, env bool) bool {
	if len(values) > 64 {
		return false
	}
	for key, value := range values {
		if !env && key == "cellglen.io/fixed-clock-unix" {
			seconds, err := strconv.ParseInt(value, 10, 64)
			clock := nodeagent.DeterministicRolloutSpec{FixedClockUnix: seconds}
			if err != nil || !clock.Valid() {
				return false
			}
		}
		if key == "" || key == guestproxy.TCPPortsMetadata || key == guestproxy.HTTPPortsMetadata || len(key) > 128 || len(value) > 4096 || strings.ContainsRune(value, 0) || (env && !environmentKey.MatchString(key)) || (!env && (key == retiredLifecycleHooksMetadata || strings.HasPrefix(key, spawnMetadataPrefix))) {
			return false
		}
	}
	return true
}

type createRequest struct {
	TemplateID       string                           `json:"templateID"`
	Image            string                           `json:"image,omitempty"`
	AutoImport       bool                             `json:"autoImport,omitempty"`
	CPUCount         int                              `json:"cpuCount,omitempty"`
	MemoryMB         int                              `json:"memoryMB,omitempty"`
	DiskSizeMB       int                              `json:"diskSizeMB,omitempty"`
	StorageBindingID string                           `json:"storageBindingID"`
	StorageMode      string                           `json:"storageMode,omitempty"`
	VolumeMounts     []volumeMount                    `json:"volumeMounts,omitempty"`
	Volumes          volumeAttachments                `json:"volumes,omitempty"`
	SharedDirs       []firecracker.SharedDirMountSpec `json:"sharedDirs,omitempty"`
	HTTPPorts        []int                            `json:"httpPorts,omitempty"`
	TCPPorts         []uint16                         `json:"tcpPorts,omitempty"`
	Tolerations      []Toleration                     `json:"tolerations,omitempty"`
	Metadata         map[string]string                `json:"metadata"`
	EnvVars          map[string]string                `json:"envVars"`
	Timeout          *int                             `json:"timeout"`
	AllowInternet    *bool                            `json:"allow_internet_access"`
	Network          json.RawMessage                  `json:"network"`
	Egress           json.RawMessage                  `json:"egress"`
	QoS              *qos.WorkloadQoS                 `json:"qos,omitempty"`
	egress           egress.Request
	networkRules     map[string][]e2bNetworkRule
	hasNetworkRules  bool
	SpawnCapability  *spawnCapabilityOptions             `json:"spawnCapability,omitempty"`
	SubSpawn         *spawnCapabilityOptions             `json:"subSpawn,omitempty"`
	NodeSelector     *LabelSelector                      `json:"nodeSelector,omitempty"`
	Deterministic    *nodeagent.DeterministicRolloutSpec `json:"deterministic,omitempty"`
	Secure           bool                                `json:"secure"`
	IAM              *json.RawMessage                    `json:"iam"`
	MCP              *json.RawMessage                    `json:"mcp"`
	AutoPause        *bool                               `json:"autoPause"`
	AutoPauseMemory  bool                                `json:"autoPauseMemory"`
	AutoResume       autoResumeOption                    `json:"autoResume"`
}

func (r *createRequest) autoPauseEnabled() bool {
	return r.AutoPause != nil && *r.AutoPause
}

func (r *createRequest) unsupportedOverrides() bool {
	return r.IAM != nil || r.MCP != nil || r.AutoResume == autoResumeEnabled && !r.autoPauseEnabled()
}

func (r *createRequest) applyLifecycle(command *nodeagent.CreateRequest) {
	command.AutoPause = r.autoPauseEnabled()
	command.DisableAutoResume = command.AutoPause && r.AutoResume == autoResumeDisabled
}

func (s *sandboxGateway) timeout(value *int) (int, error) {
	cfg := s.liveConfig()
	seconds := cfg.DefaultTimeoutSeconds
	if value != nil {
		seconds = *value
	}
	if seconds < 1 || seconds > cfg.MaxTimeoutSeconds {
		return 0, errors.New("timeout outside configured limits")
	}
	return seconds, nil
}
func (s *sandboxGateway) requestFor(node *executionNode, seconds int) (nodeagent.CreateRequest, error) {
	return s.requestForTemplate(node, s.cfg.TemplateID, seconds)
}
func (s *sandboxGateway) requestForTemplate(node *executionNode, templateID string, seconds int) (nodeagent.CreateRequest, error) {
	id, err := core.NewExecutionID(node.info.RouteTag, false)
	return nodeagent.CreateRequest{ID: id, OperationID: id, TemplateID: templateID, TimeoutSeconds: seconds}, err
}

// Keep credentials out of sandboxDetails: that projection is also used by
// list, inspect and suspend, which do not grant access to the guest.
func attachAccessTokens(result map[string]any, instance core.Instance) {
	result["envdAccessToken"] = instance.AccessToken
	result["trafficAccessToken"] = guestproxy.DeriveTrafficAccessToken(instance.AccessToken, instance.ID)
}

// Missing runtime metadata must not hide authoritative paused/hibernated state.
func (s *sandboxGateway) descriptor(instance core.Instance, details bool) (map[string]any, bool) {
	version, ok := instance.EnvdVersion()
	if !ok && !(details && isSuspendedState(instance.State)) {
		return nil, false
	}
	if details {
		return e2bState(s.sandboxDetails(instance, version), instance.State), true
	}
	result := map[string]any{"clientID": s.cfg.ClusterID, "sandboxID": instance.ID, "templateID": instance.TemplateID, "envdVersion": version}
	attachAccessTokens(result, instance)
	if domain := s.liveConfig().SandboxDomain; domain != "" {
		result["domain"] = domain
	}
	result["egress"] = effectiveEgress(instance.Egress)
	return result, true
}

// Native lifecycle endpoints report the authoritative state even when runtime
// metadata is unavailable. E2B accepts only "paused" for a stopped sandbox.
func (s *sandboxGateway) details(instance core.Instance) map[string]any {
	version, _ := instance.EnvdVersion()
	return s.sandboxDetails(instance, version)
}

func (s *sandboxGateway) e2bDetails(instance core.Instance) map[string]any {
	return e2bState(s.details(instance), instance.State)
}

func e2bState(result map[string]any, state string) map[string]any {
	if state == "hibernated" || state == "remote-hibernated" {
		result["state"], result["cellglenState"] = "paused", state
	}
	return result
}

func sandboxFailureReason(instance core.Instance) string {
	switch instance.ErrorCode {
	case "oom_killed":
		return sandboxFailureMessage("sandbox_oom_killed")
	case "unexpected_exit":
		if exit := instance.Exit; exit != nil {
			if exit.Signal != 0 {
				return "sandbox process was terminated by signal " + strconv.Itoa(exit.Signal)
			}
			if exit.ExitCode != nil {
				return "sandbox process exited unexpectedly with code " + strconv.Itoa(*exit.ExitCode)
			}
		}
		return "sandbox process exited unexpectedly"
	case "template_build_failed":
		return "sandbox template build failed"
	case "node_capacity":
		return "execution node had insufficient capacity to start the sandbox"
	case "storage_busy":
		return "sandbox storage was busy during startup"
	case "expired":
		return "sandbox expired before startup completed"
	default:
		return "sandbox startup failed"
	}
}

func (s *sandboxGateway) sandboxDetails(instance core.Instance, version string) map[string]any {
	result := map[string]any{"clientID": s.cfg.ClusterID, "sandboxID": instance.ID, "templateID": instance.TemplateID, "cpuCount": instance.CPUCount, "memoryMB": instance.MemoryMB, "diskSizeMB": instance.DiskSizeMB, "startedAt": instance.CreatedAt, "endAt": instance.ExpiresAt, "state": instance.State, "metadata": publicMetadata(instance.Metadata)}
	if instance.State == "failed" {
		result["errorCode"], result["failureReason"] = instance.ErrorCode, sandboxFailureReason(instance)
		if instance.Exit != nil {
			result["exit"] = instance.Exit
		}
	}
	if domain := s.liveConfig().SandboxDomain; domain != "" {
		result["domain"] = domain
	}
	result["egress"] = effectiveEgress(instance.Egress)
	result["autoPause"] = instance.AutoPause
	onTimeout := "kill"
	if instance.AutoPause {
		onTimeout = "pause"
	}
	result["lifecycle"] = map[string]any{"onTimeout": onTimeout, "autoResume": instance.TrafficAutoResume()}
	result["network"] = e2bNetworkView(instance.Egress)
	result["allowInternetAccess"] = len(instance.Egress.Effective) != 0 || len(instance.Egress.Domains) != 0
	if instance.StorageBindingID != "" {
		result["volumeMounts"] = []volumeMount{{Name: instance.StorageBindingID, Path: "/dataset"}}
	} else {
		result["volumeMounts"] = []volumeMount{}
	}
	if version != "" && instance.State != "failed" {
		result["envdVersion"] = version
	}
	return result
}

func versionUnavailableMessage(instance core.Instance, operationKey string) string {
	// Quote bounded identifiers before they enter SDK-visible correlation text.
	quote := func(value string) string {
		if len(value) > 256 {
			value = value[:256]
		}
		return strconv.QuoteToASCII(value)
	}
	message := "runtime_version_unavailable: SDK descriptor unavailable; this does not prove execution failed or never started; sandboxID=" + quote(instance.ID) +
		" owner.nodeID=" + quote(instance.Owner.NodeID) + " owner.incarnation=" + quote(instance.Owner.Incarnation) + " owner.generation=" + strconv.FormatUint(instance.Owner.Generation, 10)
	if operationKey != "" {
		if _, operationID, known := strings.Cut(operationKey, ":"); known {
			message += " operationID=" + quote(operationID)
		}
		message += " operationKey=" + quote(operationKey)
	}
	return message
}

func (s *sandboxGateway) writeDescriptor(w http.ResponseWriter, status int, instance core.Instance, details bool, operationKey string) bool {
	result, ok := s.descriptor(instance, details)
	if !ok {
		reject(w, http.StatusConflict, versionUnavailableMessage(instance, operationKey))
		return false
	}
	writeJSON(w, status, result)
	return true
}
func (s *sandboxGateway) creationError(w http.ResponseWriter, err error) {
	s.operationError(w, err, "sandbox initialization failed")
}

func (s *sandboxGateway) operationError(w http.ResponseWriter, err error, message string) {
	if s.rejectIfFailed(w, core.Instance{}, err) {
		return
	}
	var policy *guestproxy.Error
	var execution *nodeagent.Error
	switch {
	case errors.Is(err, ErrNoMatchingLabelNode):
		s.red.IncRejection(string(observability.RejectLabelMismatch))
		reject(w, http.StatusServiceUnavailable, LabelPlacementRefusalReason)
	case errors.As(err, &policy):
		reject(w, policy.Status, policy.Message)
	case errors.Is(err, nodeagent.ErrDenied):
		reject(w, 401, "invalid sandbox credentials")
	case errors.Is(err, nodeagent.ErrNotFound) || errors.As(err, &execution) && execution.Code == "expired":
		reject(w, 404, "sandbox not found")
	case errors.As(err, &execution) && execution.Code == "shared_dirs_unavailable" && nodeagent.NotAccepted(err):
		reject(w, http.StatusConflict, "requested shared directories are not available on this node")
	case errors.As(err, &execution) && execution.Code == "template_manifest_mismatch":
		reject(w, http.StatusConflict, "template generation changed")
	case errors.Is(err, worker.ErrRetiredCheckpointHooks):
		reject(w, http.StatusConflict, worker.ErrRetiredCheckpointHooks.Error())
	case errors.Is(err, nodeagent.ErrRewindVolumesAttached):
		rejectWithHint(w, http.StatusConflict, "writable_volumes_attached", "snapshot capture is not supported while writable volumes are attached", writableVolumesHint)
	case errors.Is(err, nodeagent.ErrConflict):
		reject(w, 409, "sandbox operation in progress")
	case errors.As(err, &execution) && execution.Code == "lifetime_unsupported":
		reject(w, 501, "native lifetime control is not supported")
	case errors.As(err, &execution) && execution.Code == "storage_busy":
		reject(w, 409, "storage has open handles; close them before refreshing credentials")
	case errors.As(err, &execution) && execution.Code == qosExceedsPolicy && nodeagent.NotAccepted(err):
		rejectWithHint(w, http.StatusBadRequest, qosExceedsPolicy, "requested QoS exceeds the template or host limits", "Tighten the QoS override or omit it to inherit the limits.")
	case errors.As(err, &execution) && (execution.Code == "egress_not_permitted" || execution.Code == "egress_restore_incompatible") && nodeagent.NotAccepted(err):
		reject(w, http.StatusBadRequest, execution.Code)
	case errors.As(err, &execution) && execution.Code == "storage_not_applicable":
		reject(w, 409, "storage credential refresh is not applicable to storageMode none")
	case errors.As(err, &execution) && execution.Code == "remote_suspension_unsupported" && execution.AuthenticatedDisposition() && nodeagent.NotAccepted(err):
		reject(w, http.StatusNotImplemented, "remote suspension is not supported")
	case nodeagent.NotAccepted(err):
		if errors.As(err, &execution) && (execution.Code == "node_capacity" || execution.Code == "snapshot_capacity") {
			s.recordCapacityRejection()
		}
		reject(w, 503, message)
	default:
		// Replayable SDK POSTs can retry 502 too. Lifetime callers must use a
		// stable operation identity (or disable retries); never report 2xx here.
		reject(w, 502, message+"; outcome unknown")
	}
}

type autoResumeOption uint8

const (
	autoResumeDefault autoResumeOption = iota
	autoResumeDisabled
	autoResumeEnabled
)

func (o *autoResumeOption) UnmarshalJSON(raw []byte) error {
	switch string(bytes.TrimSpace(raw)) {
	case "null":
		*o = autoResumeDefault
	case "false":
		*o = autoResumeDisabled
	case "true":
		*o = autoResumeEnabled
	default:
		fields, err := createIntentObject(raw, "enabled")
		var enabled bool
		if err != nil || !createIntentRequired(fields, "enabled", &enabled) {
			return errCreateIntentShape
		}
		if enabled {
			*o = autoResumeEnabled
		} else {
			*o = autoResumeDisabled
		}
	}
	return nil
}

func (s *sandboxGateway) create(w http.ResponseWriter, r *http.Request) {
	w, r, trace := s.traceRequest(w, r, phasetrace.CategoryCreate)
	var request createRequest
	decoding := trace.Start(phasetrace.CategoryCreate, "decode")
	decodeErr := decode(w, r, &request)
	decoding.End()
	if decodeErr != nil {
		reject(w, 400, "invalid creation request")
		return
	}
	if _, retired := request.Metadata[retiredLifecycleHooksMetadata]; retired {
		reject(w, http.StatusBadRequest, "cellglen.lifecycleHooks metadata is no longer supported")
		return
	}
	if !request.Deterministic.Valid() {
		reject(w, http.StatusBadRequest, nodeagent.ErrInvalidRolloutClock.Error())
		return
	}
	if !mapsValid(request.Metadata, false) || !mapsValid(request.EnvVars, true) {
		reject(w, 400, "invalid metadata or environment variables")
		return
	}
	if msg := request.imageConflict(); msg != "" {
		reject(w, http.StatusBadRequest, msg)
		return
	}
	templateID := request.TemplateID
	if templateID == "" && request.Image == "" {
		if s.cfg.TemplateID == "" {
			reject(w, 400, "templateID is required when no default template is configured")
			return
		}
		templateID = s.cfg.TemplateID
	}
	if request.Image == "" && !identifier.MatchString(templateID) {
		reject(w, 404, "template not found")
		return
	}
	principal := spawnPrincipal(r.Context())
	mint := request.SpawnCapability
	var spawnBound *egress.Ceiling
	if principal != nil {
		spawnBound, mint = s.authorizeSpawnCreate(w, r, principal, &request, templateID)
		if spawnBound == nil {
			return
		}
		request.StorageMode = "none"
	} else {
		if request.SubSpawn != nil {
			reject(w, http.StatusBadRequest, "subSpawn requires a spawn capability")
			return
		}
		if mint != nil {
			if s.spawnKeys == nil {
				reject(w, http.StatusNotImplemented, "spawn capabilities are disabled")
				return
			}
			if r.URL.Path != "/v2/sandboxes" || core.IsSnapshotID(templateID) || asyncRequested(r) || mint.constrain(s.cfg.Egress) != nil {
				reject(w, http.StatusBadRequest, "spawnCapability requires a synchronous fresh POST /v2/sandboxes create with valid options")
				return
			}
		}
	}
	if core.IsSnapshotID(templateID) {
		if request.HTTPPorts != nil {
			reject(w, 400, "snapshot restore cannot override httpPorts")
			return
		}
		if len(request.TCPPorts) != 0 {
			reject(w, 400, "snapshot restore cannot override tcpPorts")
			return
		}
		s.restoreFromE2BCreate(w, r, templateID, request, trace)
		return
	}
	var manifest, resolvedBuildID string
	var err error
	if request.Image == "" {
		lookup := trace.Start(phasetrace.CategoryCreate, "template")
		templateID, manifest, resolvedBuildID, err = s.resolveUserTemplateAlias(r.Context(), templateID)
		lookup.End()
		if err != nil {
			templateBuildError(w, err)
			return
		}
		if principal != nil && (core.IsSnapshotID(templateID) || !slices.Contains(principal.claims.AllowedTemplates, templateID)) {
			reject(w, http.StatusForbidden, "resolved template is not permitted by the spawn capability")
			return
		}
		if known, complete := s.router.templateStatus(templateID); !known && manifest == "" {
			if complete {
				reject(w, 404, "template not found")
			} else {
				s.rejectCapacity(w, "no accepting execution node")
			}
			return
		}
	}
	if request.unsupportedOverrides() {
		reject(w, 400, "IAM, MCP and pause/resume overrides are not supported")
		return
	}
	seconds, err := s.timeout(request.Timeout)
	if err != nil {
		reject(w, 400, err.Error())
		return
	}
	storageMode, bindingID, err := s.resolveStorageSelection(request.StorageMode, request.StorageBindingID, request.VolumeMounts, false)
	if err != nil {
		reject(w, 400, err.Error())
		return
	}
	var dynCreds []egressbroker.DynamicRoute
	if len(request.networkRules) > 0 {
		dynCreds, err = s.resolveNetworkRules(r.Context(), request.networkRules)
		if err != nil {
			reject(w, 400, err.Error())
			return
		}
		defer egressbroker.ClearDynamicRoutes(dynCreds)
	}
	var publication templatebuild.BuildRecord
	entry := keyedEntry(r.Context())
	awaitBuild := ""
	if request.Image != "" {
		var ok bool
		if entry != nil && entry.replaying && strings.HasPrefix(entry.operationID, "import-") {
			// A pending owner binding predates the current tag. Do not resolve
			// (or start importing) whatever the tag happens to point at now.
			awaitBuild = entry.importBuildID()
			publication, ok = s.boundImport(w, r, entry, awaitBuild)
		} else {
			publication, ok = s.resolveCreateImage(w, r.Context(), &request)
			if publication.Status == templatebuild.StatusBuilding {
				awaitBuild = publication.BuildID
			}
		}
		if !ok {
			return
		}
		templateID, manifest = publication.Spec.TemplateID, publication.ManifestSHA256
	}
	var lastErr error
	var tried [maxCreateAttempts]*executionNode
	async := asyncRequested(r) || awaitBuild != ""
	labelTemplate := templateID
	if manifest != "" || awaitBuild != "" {
		labelTemplate = "" // include cold receivers; try warm placement first
	}
	labels, err := s.placementLabels(labelTemplate, request.NodeSelector, request.HTTPPorts, request.TCPPorts, async, request.SharedDirs)
	if len(request.SharedDirs) != 0 && len(labels) == 0 {
		reject(w, http.StatusConflict, "no eligible node permits the requested shared directories")
		return
	}
	if err != nil {
		s.creationError(w, err)
		return
	}
	if request.HTTPPorts != nil {
		if request.Metadata == nil {
			request.Metadata = make(map[string]string, 1)
		} else {
			request.Metadata = maps.Clone(request.Metadata)
		}
		encoded, _ := json.Marshal(request.HTTPPorts)
		request.Metadata[guestproxy.HTTPPortsMetadata] = string(encoded)
	}
	requiresPlaceholderSubstitutions := egressbroker.HasSubstitutions(dynCreds)
	placement := capacityRequest{
		templateID: templateID, labels: labels, tolerations: request.Tolerations, p2c: s.cfg.PlacementP2C, async: async,
		storage:                          placementStorage{Mode: storageMode, BindingID: bindingID},
		requiresPlaceholderSubstitutions: requiresPlaceholderSubstitutions,
	}
	if principal != nil && entry != nil && entry.replaying {
		// A bound but unresolved result cannot establish that the previous
		// dispatch was charged. Never authorize a new node effect on replay.
		reject(w, http.StatusConflict, "spawn creation outcome unresolved")
		return
	}
	cold := awaitBuild != ""
	for attempt := range maxCreateAttempts {
		placement.asyncToken = 0
		if r.Context().Err() != nil {
			return
		}
		var node *executionNode
		var complete func()
		selection := trace.Start(phasetrace.CategoryCreate, "placement")
		if entry != nil && entry.replaying {
			node, complete, err = s.router.boundCreateNode(entry, requiresPlaceholderSubstitutions)
		} else {
			if !cold {
				if s.cfg.PlacementProfile == "capacity-v1" {
					node, complete, err = s.router.capacityCandidate(r.Context(), &placement)
				} else {
					node, complete, err = s.router.selectCandidate(r.Context(), templateID, true, tried[:attempt], labels, request.Tolerations, requiresPlaceholderSubstitutions)
				}
				// Never turn a generation mismatch into a cold install of the
				// invalidated publication on a different node.
				cold = err != nil && manifest != "" && (attempt == 0 || lastErr != nil)
			}
			if cold {
				if publication.BuildID == "" {
					publication, err = s.readyPublication(r.Context(), templateID, manifest)
					if err != nil {
						selection.End()
						templateBuildError(w, err)
						return
					}
				}
				node, complete, err = s.router.candidateForProfile(r.Context(), publication.Spec, &placement, tried[:attempt])
			}
		}
		selection.End()
		if err != nil {
			break
		}
		tried[attempt] = node
		observed, ok := s.router.nodeTemplate(node, templateID)
		lazy := !ok && manifest != "" && awaitBuild == ""
		if lazy && publication.BuildID == "" {
			publication, err = s.readyPublication(r.Context(), templateID, manifest)
			if err != nil {
				complete()
				templateBuildError(w, err)
				return
			}
		}
		if awaitBuild == "" && !lazy && (!ok || !matchesPublication(observed, manifest)) {
			s.invalidateManagedTemplate(templateID, manifest, cmp.Or(publication.BuildID, resolvedBuildID))
			complete()
			continue
		}
		if lazy || awaitBuild != "" {
			if err := s.recordLazyInstall(r.Context(), node, publication); err != nil {
				complete()
				templateBuildError(w, err)
				return
			}
		}
		if lastErr == nil {
			s.retryBudget.Deposit()
		} else if !s.retryBudget.TryRetry() {
			complete()
			break
		}
		scopedSeconds, release, allowed := s.admitScopedCreate(w, r.Context(), node, request.Timeout, seconds)
		if !allowed {
			complete()
			return
		}
		command, err := s.createRequestFor(r, node, templateID, scopedSeconds, awaitBuild)
		if err != nil {
			if release != nil {
				release()
			}
			complete()
			recordWriteError(w, err)
			reject(w, 503, "sandbox identity unavailable")
			return
		}
		switch {
		case awaitBuild != "":
			profile := buildProfile(publication.Spec)
			command.AwaitTemplateBuildID, command.ProfileHint = awaitBuild, &profile
			if s.cfg.TemplateBuild != nil {
				command.TemplateBuildTimeoutSeconds = s.cfg.TemplateBuild.BuildTimeoutSeconds
			}
		case lazy:
			command.TemplateManifestSHA256 = manifest
			command.LazyTemplateSync = syncRequest(publication)
		default:
			command.TemplateManifestSHA256 = observed.ManifestSHA256
		}
		command.Placement = request.NodeSelector.requiredPlacement()
		command.StorageBindingID = bindingID
		command.StorageMode = storageMode
		command.Volumes = request.Volumes
		command.SharedDirs = request.SharedDirs
		command.Deterministic = request.Deterministic
		command.Metadata, command.EnvVars = request.Metadata, request.EnvVars
		if len(request.TCPPorts) != 0 {
			command.Metadata = tcpMetadata(request.Metadata, command.ID, request.TCPPorts)
		}
		request.applyLifecycle(&command)
		command.Egress = request.egress
		command.QoS = request.QoS // Replays compare the same override; only the node resolves policy.
		var settleSpawn func(error)
		if principal != nil {
			settleSpawn = s.prepareSpawnDispatch(w, r.Context(), principal, spawnBound, &command, node.config.Address != "")
			if settleSpawn == nil {
				if entry != nil {
					entry.createOwner = createOwner{}
				}
				if release != nil {
					release()
				}
				complete()
				return
			}
		}
		call := trace.Start(phasetrace.CategoryCreate, "node_create")
		command.DynamicCredentials = dynCreds
		instance, err := s.router.createOnNode(r.Context(), node.config.ID, node.service, command)
		if settleSpawn != nil {
			settleSpawn(err)
		}
		if release != nil {
			release()
		}
		call.End()
		if async && instance.State == "failed" {
			complete()
			s.rejectFailedCreate(w, entry, instance, err)
			return
		}
		if err == nil && placement.asyncToken != 0 {
			s.router.completeSelection(placement.asyncToken, true)
		} else {
			complete()
		}
		if err == nil {
			if needsOrphanReclaim(r.Context(), nil) {
				s.reclaimOrphanedExecution(node, command.ID)
				return
			}
			if principal != nil && instance.ExpiresAt.After(command.ExpiresNoLaterThan) {
				s.reclaimOrphanedExecution(node, command.ID)
				reject(w, http.StatusBadGateway, "sandbox lease exceeded spawn deadline")
				return
			}
			key := "create:" + command.OperationID
			if mint != nil {
				s.spawnCreateResponse(w, r, instance, key, mint)
			} else {
				s.writeCreateResponse(w, r, instance, key, awaitBuild)
			}
			return
		}
		if principal != nil {
			var failure *nodeagent.Error
			if errors.As(err, &failure) && failure.Code == "egress_not_permitted" && nodeagent.NotAccepted(err) {
				if entry != nil {
					entry.recordRefusal(err)
				}
				reject(w, http.StatusForbidden, "egress is not permitted by the execution node")
				return
			}
		}
		if entry != nil && entry.replaying || !node.isSpilloverRefusal(err) {
			if needsOrphanReclaim(r.Context(), err) {
				s.reclaimOrphanedExecution(node, command.ID)
			}
			s.creationError(w, err)
			return
		}
		if entry != nil {
			entry.recordRefusal(err)
		}
		var refusal *nodeagent.Error
		if errors.As(err, &refusal) && refusal.Code == "node_capacity" {
			s.router.coolDown(node, refusal.PlacementHint)
		}
		lastErr = err
	}
	if lastErr != nil {
		var refusal *nodeagent.Error
		if async && errors.As(lastErr, &refusal) && refusal.Code == "node_capacity" {
			s.rejectCapacity(w, refusal.Code)
			return
		}
		s.creationError(w, lastErr)
	} else {
		s.rejectCapacity(w, "no accepting execution node")
	}
}

func (s *sandboxGateway) selectFreshStorage(mode, bindingID string) (string, string, error) {
	if mode == "" && bindingID == "" {
		if s.cfg.DefaultStorageBindingID != "" {
			mode, bindingID = "binding", s.cfg.DefaultStorageBindingID
		} else if s.cfg.DefaultStorageMode == "none" {
			mode = "none"
		} else {
			return "", "", errors.New("no default storage binding configured; select storageMode none or an explicit binding")
		}
	}
	if err := core.ValidateStorageMode(mode, bindingID); err != nil {
		return "", "", err
	}
	if mode != "none" {
		if _, ok := s.currentBindings()[bindingID]; !ok {
			return "", "", errors.New("unknown storage binding")
		}
	}
	return mode, bindingID, nil
}
func (s *sandboxGateway) owned(ctx context.Context, id string) (core.Instance, error) {
	node, err := s.router.resolve(id)
	if err != nil {
		return core.Instance{}, err
	}
	return node.service.Instance(ctx, id)
}
func (s *sandboxGateway) instanceError(w http.ResponseWriter, err error) {
	s.operationError(w, err, "sandbox operation failed")
}
func (s *sandboxGateway) info(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	instance, err := s.owned(r.Context(), id)
	if principal := spawnPrincipal(r.Context()); principal != nil && (instance.ID != id || !principal.owns(instance)) {
		reject(w, http.StatusNotFound, "sandbox not found")
		return
	}
	if instance.State == "failed" {
		// Older nodes report async failure causes only in the response code.
		var failure *nodeagent.Error
		if instance.ErrorCode == "" && errors.As(err, &failure) {
			instance.ErrorCode = failure.Code
		}
		if !strings.HasPrefix(r.URL.Path, "/v2/") && (instance.Exit != nil || instance.ErrorCode == "oom_killed" || instance.ErrorCode == "unexpected_exit") {
			s.instanceError(w, nodeagent.ErrNotFound)
			return
		}
		writeJSON(w, http.StatusOK, s.e2bDetails(instance))
		return
	}
	if err != nil {
		s.instanceError(w, err)
		return
	}
	if instance.State == "queued" || instance.State == "starting" || strings.HasPrefix(r.URL.Path, "/v2/") && instance.State == "running" {
		writeJSON(w, http.StatusOK, s.e2bDetails(instance))
		return
	}
	if instance.State != "running" && !isSuspendedState(instance.State) {
		s.instanceError(w, nodeagent.ErrConflict)
		return
	}
	s.writeDescriptor(w, 200, instance, true, "")
}
func (s *sandboxGateway) kill(w http.ResponseWriter, r *http.Request) {
	if principal := spawnPrincipal(r.Context()); principal != nil && !s.checkSpawnChild(w, r, principal) {
		return
	}
	id := r.PathValue("id")
	node, err := s.router.resolve(id)
	if err != nil {
		s.instanceError(w, err)
		return
	}
	s.deleteOnNode(w, r.Context(), node, id)
}

func (s *sandboxGateway) deleteOnNode(w http.ResponseWriter, ctx context.Context, node *executionNode, id string) {
	if err := node.service.Remove(ctx, id); err != nil {
		s.instanceError(w, err)
		return
	}
	if sink := s.currentSink(); sink != nil && !s.sharesEventSink(node) {
		sink.Emit(observability.RuntimeEvent{Type: observability.EventSandboxDeleted, SandboxID: id, NodeID: node.config.ID})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *sandboxGateway) capture(w http.ResponseWriter, r *http.Request) {
	if err := emptyBody(w, r); err != nil {
		reject(w, 400, "snapshot capture takes no options")
		return
	}
	node, err := s.router.resolve(r.PathValue("id"))
	if err != nil {
		s.instanceError(w, err)
		return
	}
	operation, err := core.NewExecutionID(node.info.RouteTag, true)
	if err != nil {
		reject(w, 503, "snapshot identity unavailable")
		return
	}
	snapshot, err := node.service.Capture(r.Context(), r.PathValue("id"), operation)
	if err != nil {
		s.operationError(w, err, "snapshot capture failed")
		return
	}
	writeJSON(w, 201, snapshot)
}

func (s *sandboxGateway) snapshotInfo(w http.ResponseWriter, r *http.Request) {
	node, err := s.router.resolve(r.PathValue("id"))
	var snapshot core.Snapshot
	if err == nil {
		snapshot, err = node.service.Snapshot(r.Context(), r.PathValue("id"))
	}
	if err != nil {
		s.instanceError(w, err)
		return
	}
	writeJSON(w, 200, snapshot)
}

func (s *sandboxGateway) deleteSnapshot(w http.ResponseWriter, r *http.Request) {
	node, err := s.router.resolve(r.PathValue("id"))
	if err == nil {
		err = node.service.RemoveSnapshot(r.Context(), r.PathValue("id"))
	}
	if err != nil {
		s.instanceError(w, err)
		return
	}
	w.WriteHeader(204)
}
func (s *sandboxGateway) restore(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Timeout          *int              `json:"timeout"`
		StorageMode      string            `json:"storageMode,omitempty"`
		StorageBindingID string            `json:"storageBindingID"`
		CredentialRoutes []string          `json:"credentialRoutes,omitempty"`
		Volumes          volumeAttachments `json:"volumes,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := decode(w, r, &request); err != nil {
			reject(w, 400, "invalid restore request")
			return
		}
	}
	var restoreRoutes []string
	if len(request.CredentialRoutes) > 0 {
		var err error
		restoreRoutes, err = egress.NormalizeCredentialRoutes(request.CredentialRoutes)
		if err != nil {
			reject(w, 400, "invalid restore request")
			return
		}
	}
	seconds, err := s.timeout(request.Timeout)
	if err != nil {
		reject(w, 400, err.Error())
		return
	}
	node, err := s.router.resolve(r.PathValue("id"))
	if err != nil {
		s.instanceError(w, err)
		return
	}
	if !s.router.admits(node) {
		s.rejectCapacity(w, "no accepting execution node")
		return
	}
	seconds, done, allowed := s.admitScopedCreate(w, r.Context(), node, request.Timeout, seconds)
	if !allowed {
		return
	}
	if done != nil {
		defer done()
	}
	command, err := s.requestFor(node, seconds)
	if err != nil {
		reject(w, 503, "sandbox identity unavailable")
		return
	}
	// The node derives the template from the retained fork, not the current
	// controller default or a source instance that may already be deleted.
	command.TemplateID = ""
	command.StorageMode = request.StorageMode
	command.StorageBindingID = request.StorageBindingID
	command.Volumes = request.Volumes
	if len(restoreRoutes) > 0 {
		command.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: restoreRoutes}}
	}
	instance, err := node.service.RestoreSandbox(r.Context(), r.PathValue("id"), command)
	if err != nil {
		if needsOrphanReclaim(r.Context(), err) {
			s.reclaimOrphanedExecution(node, command.ID)
		}
		s.creationError(w, err)
		return
	}
	if r.Context().Err() != nil {
		s.reclaimOrphanedExecution(node, command.ID)
		return
	}
	s.writeDescriptor(w, 201, instance, false, "restore:"+command.OperationID)
}

func needsOrphanReclaim(reqCtx context.Context, err error) bool {
	// A deterministic submission may be replaying an existing binding. Only
	// anonymous creates prove ownership of a fresh ID for disconnect cleanup.
	if entry := keyedEntry(reqCtx); entry != nil {
		if err != nil {
			entry.recordRefusal(err)
		}
		return false
	}
	if err == nil {
		return reqCtx.Err() != nil
	}
	// A fresh ID does not prove native custody. Leave an indeterminate
	// startup to the execution node even if the caller disconnected.
	if worker.IsIndeterminateCustody(err) {
		return false
	}
	if nodeagent.NotAccepted(err) {
		return false
	}
	var execution *nodeagent.Error
	if errors.As(err, &execution) {
		if execution.Cleaned && !execution.Pending {
			return false
		}
		// Node explicitly reported startup failure (not a lost reply to a live VM).
		if execution.Code == "execution_failed" || execution.Code == "template_build_failed" {
			return true
		}
	}
	// Only reclaim an uncertain/transport-errored anonymous create when the
	// caller itself cancelled or disconnected; a lost node reply while the
	// caller is still active retains the original handle for inspection.
	return reqCtx.Err() != nil
}

// reclaimOrphanedExecution cleans up an anonymous-ID sandbox whose caller will
// never receive its ID (post-admission startup failure or client disconnect).
// Explicit-ID durable APIs (/v1/create-intents, /v1/checkpoints/.../restore)
// return the ID to callers and manage custody separately.
func (s *sandboxGateway) reclaimOrphanedExecution(node *executionNode, id string) {
	if node == nil || node.service == nil || id == "" {
		return
	}
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = node.service.Remove(nodeagent.WithInternalRemove(cleanupCtx), id)
}

func (s *sandboxGateway) reclaimOrphanedSnapshot(node *executionNode, id string) {
	if node == nil || node.service == nil || id == "" {
		return
	}
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = node.service.RemoveSnapshot(cleanupCtx, id)
}
func (s *sandboxGateway) refreshStorage(w http.ResponseWriter, r *http.Request) {
	if err := emptyBody(w, r); err != nil {
		reject(w, 400, "storage refresh takes no credential or network options")
		return
	}
	node, err := s.router.resolve(r.PathValue("id"))
	if err != nil {
		s.instanceError(w, err)
		return
	}
	operation, err := core.NewExecutionID(node.info.RouteTag, false)
	if err != nil {
		reject(w, 503, "operation identity unavailable")
		return
	}
	if _, err = node.service.RefreshStorage(r.Context(), r.PathValue("id"), operation); err != nil {
		s.operationError(w, err, "storage refresh failed")
		return
	}
	w.WriteHeader(204)
}

// Load reads trusted operator configuration, not request-controlled settings.
func Load(path string) (Config, error) {
	var cfg Config
	file, err := os.Open(path)
	if err != nil {
		return cfg, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return cfg, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > maxControllerConfigBytes {
		return cfg, errors.New("configuration must be a private regular file (0600), at most 1 MiB")
	}
	return decodeConfig(io.LimitReader(file, maxControllerConfigBytes))
}
