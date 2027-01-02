package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/sharedfs"
)

// ErrStandbyPoolRestart indicates a change to the startup-only embedded standby pool.
var ErrStandbyPoolRestart = errors.New("standbyPool changes require restarting the controller")

// ServerHotReloader pins the cluster and listener paths. Each controller
// identity transition must be authorized by the previous validated role set.
// Only an explicit signal reloads the local data-plane and governance fields.
type ServerHotReloader struct {
	Cert    *core.CertReloader
	Keys    *core.APIKeySet
	metrics observability.PrometheusAuth
	tcpCert *core.CertReloader

	mu            sync.Mutex
	path, cluster string
	roles         atomic.Pointer[controlstreams.IdentityTopologySnapshot]
}

// NewServerHotReloader binds the shared leaf before New constructs the node
// transports. The listener obtains that same leaf through Server.TLSConfig.
func NewServerHotReloader(path string, cfg *Config) (*ServerHotReloader, error) {
	keys, err := core.NewAPIKeySet(cfg.APIKeySHA256, cfg.PreviousAPIKeySHA256)
	if err != nil {
		return nil, err
	}
	cfg.defaultControllerIdentity()
	roles := identityConfig(cfg)
	if err := roles.ValidateRoles(); err != nil {
		return nil, err
	}
	if len(roles.ControllerIdentities) > 0 && !controlstreams.AllowsName(roles.ControllerIdentities, cfg.ControllerIdentity) {
		return nil, errors.New("controllerIdentity must be an allowed controller")
	}
	h := &ServerHotReloader{Keys: keys, path: path, cluster: cfg.ClusterID}
	if err := h.metrics.Reload(cfg.MetricsAPIKeySHA256, cfg.MetricsTokenFile); err != nil {
		return nil, err
	}
	// The boot Config remains caller-owned. Never share mutable slices
	// with a matcher that can be called concurrently by client transports.
	roles.ControllerIdentities = slices.Clone(roles.ControllerIdentities)
	roles.DataGatewayIdentities = slices.Clone(roles.DataGatewayIdentities)
	roles.RevokedSerials = slices.Clone(roles.RevokedSerials)
	if roles.MetricsIdentity != nil {
		roles.MetricsIdentity = new(*roles.MetricsIdentity)
	}
	h.roles.Store(&roles)
	if cfg.TLS != nil {
		files := *cfg.TLS
		match := func(cert *x509.Certificate) bool { return h.roles.Load().ControllerMatches(cert) }
		h.Cert, err = nodeagent.NewReloaderTLSWithRoles(&files, cfg.ControllerIdentity, match, match)
		if err != nil {
			return nil, err
		}
		cfg.TLS = &files
	}
	if cfg.TCPTLS != nil {
		h.tcpCert, err = core.NewServiceCertReloader(cfg.TCPTLS.CertFile, cfg.TCPTLS.KeyFile, nil)
		if err != nil {
			return nil, errors.New("invalid colocated TCP TLS identity")
		}
	}
	cfg.hot = h
	return h, nil
}

// ValidAPIKey rejects ambiguous headers before consulting the atomic key pair.
func (h *ServerHotReloader) ValidAPIKey(values []string) bool {
	return len(values) == 1 && h.Keys.Authorize(values[0])
}

func (h *ServerHotReloader) Reload() error {
	return h.reload(context.Background(), true, nil)
}

// ReloadCredentials rotates credentials, including the locally configured
// stream signer, without applying mounted roles or operator policy.
func (s *Server) ReloadCredentials() error {
	if s.cfg.hot == nil {
		return errors.New("controller hot reload unavailable")
	}
	ctx := cmp.Or(s.wakeBaseCtx, context.Background())
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.Join(s.reloadVault(), s.cfg.hot.reload(ctx, false, func(cfg Config) error {
		refreshCtx, cancel := context.WithTimeout(ctx, controllerStreamRefreshTimeout)
		defer cancel()
		return s.reloadIdentity(refreshCtx, &cfg, false)
	}))
}

func (s *Server) reloadVault() error {
	if s.secrets != nil {
		return s.secrets.ReloadKeyring()
	}
	return nil
}

// ReloadLocalConfig is the controller's SIGHUP path. Periodic credential
// rotation never scans exports, and remote nodes own their own host policies.
func (s *Server) ReloadLocalConfig() error {
	if s.cfg.hot == nil {
		return errors.New("controller hot reload unavailable")
	}
	ctx := cmp.Or(s.wakeBaseCtx, context.Background())
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.Join(s.reloadVault(), s.cfg.hot.reload(ctx, true, func(cfg Config) error {
		remote := len(s.cfg.Nodes) != 0 || s.cfg.NodeRegistry.enabled()
		if remote != (len(cfg.Nodes) != 0 || cfg.NodeRegistry.enabled()) {
			return errors.New("controller topology change requires explicit publication")
		}
		// Stream 1 is never gated on preparing or applying Stream 2.
		refreshCtx, cancel := context.WithTimeout(ctx, controllerStreamRefreshTimeout)
		identityErr := s.refreshIdentity(refreshCtx, &cfg)
		cancel()
		return errors.Join(identityErr, s.reloadLocalPolicy(ctx, &cfg, remote))
	}))
}

func (s *Server) reloadLocalPolicy(ctx context.Context, cfg *Config, remote bool) error {
	if !remote && s.cfg.StandbyPool.RequiresRestart(cfg.StandbyPool) {
		return ErrStandbyPoolRestart
	}
	writer := &s.policyStream.writer
	writer.Lock()
	if err := ctx.Err(); err != nil {
		writer.Unlock()
		return err
	}
	prior := s.runtime.Load()
	commit, abort, err := s.prepareControllerPolicy(controlstreams.PolicyBundle{}, cfg, nil)
	if err != nil {
		writer.Unlock()
		return err
	}
	defer func() {
		if abort != nil {
			abort()
		}
	}()
	if remote {
		defer writer.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		commit()
		abort = nil
		return nil
	}

	// Validate and stage policy before changing exports, but don't block
	// Stream 2 while the embedded node pins and scans the local trees.
	writer.Unlock()
	agent, err := s.reloadSharedFS(ctx, cfg.Worker.SharedFS)
	if err != nil {
		return err
	}
	writer.Lock()
	defer writer.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if prior != s.runtime.Load() {
		// A concurrent policy installation may have replaced resources used
		// by preparation. Never commit against that stale runtime.
		abort()
		commit, abort, err = s.prepareControllerPolicy(controlstreams.PolicyBundle{}, cfg, nil)
		if err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := agent.ReloadEmbeddedPolicy(nodeagent.Config{
		EgressBroker:               cfg.EgressBroker,
		PublicAppPorts:             cfg.PublicAppPorts,
		MaxInstances:               cfg.MaxInstances,
		MaxAsyncQueued:             cfg.MaxAsyncQueued,
		MaxConcurrentGuestRequests: cfg.MaxConcurrentGuestRequests,
		AutoPauseRetentionSeconds:  cfg.AutoPauseRetentionSeconds,
		SandboxMetrics:             cfg.SandboxMetrics,
		NodeResources:              cfg.NodeResources,
		BalloonReclaim:             cfg.BalloonReclaim,
		TieredDemotion:             cfg.TieredDemotion,
	}); err != nil {
		return err
	}
	commit()
	abort = nil
	return nil
}

func (s *Server) reloadSharedFS(ctx context.Context, cfg *sharedfs.Config) (*nodeagent.Agent, error) {
	s.router.mu.RLock()
	n := s.router.byID["local"]
	s.router.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if n == nil {
		return nil, errors.New("local execution node unavailable")
	}
	agent, ok := n.service.(*nodeagent.Agent)
	if !ok {
		return nil, errors.New("local execution agent unavailable")
	}
	if err := agent.ReloadSharedFS(cfg); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Supersede any pre-reload observation. A later generation wins as usual.
	if start, ok := s.router.beginObservation(n); ok {
		infoCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err := infoCtx.Err(); err != nil {
			s.router.observationFailed(n, start)
			return nil, err
		}
		info, err := agent.Info(infoCtx)
		if ctxErr := infoCtx.Err(); ctxErr != nil {
			err = ctxErr
		}
		if err != nil {
			s.router.observationFailed(n, start)
			return nil, err
		}
		s.router.recordObservation(n, info, s.cfg.ClusterID, start)
	}
	return agent, nil
}

func (h *ServerHotReloader) reload(ctx context.Context, rotateRoles bool, reloadPolicy func(Config) error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	data, err := core.ReadPrivateReloadFile(h.path)
	if err != nil {
		return errors.New("cannot read private controller configuration")
	}
	defer clear(data)
	cfg, err := decodeControllerJSON(bytes.NewReader(data))
	if err != nil || cfg.ClusterID != h.cluster || (cfg.TLS != nil) != (h.Cert != nil) {
		return errors.New("invalid controller reload configuration")
	}
	// Normalize validates both hashes before any credential is published.
	cfg, err = NormalizeConfigFields(cfg)
	previous := h.roles.Load()
	if err != nil || (len(previous.ControllerIdentities) != 0 || cfg.ControllerIdentity != "") &&
		!controlstreams.AllowsName(previous.ControllerIdentities, cfg.ControllerIdentity) {
		return errors.New("invalid controller reload configuration")
	}
	metricsErr := h.metrics.Reload(cfg.MetricsAPIKeySHA256, cfg.MetricsTokenFile)
	var tcpErr error
	if h.tcpCert != nil {
		tcpErr = h.tcpCert.Reload()
	}
	if rotateRoles {
		next := identityConfig(&cfg)
		h.roles.Store(&next)
	}
	if h.Cert != nil {
		if err := h.Cert.Reload(); err != nil {
			h.roles.Store(previous)
			return errors.Join(err, tcpErr, metricsErr)
		}
	}
	keyErr := h.Keys.ReloadFromHashes(cfg.APIKeySHA256, cfg.PreviousAPIKeySHA256)
	var policyErr error
	if reloadPolicy != nil {
		policyErr = reloadPolicy(cfg)
	}
	return errors.Join(keyErr, metricsErr, tcpErr, policyErr)
}

func (h *ServerHotReloader) Watch(ctx context.Context, interval time.Duration, hup <-chan os.Signal, onError func(error)) {
	core.WatchReload(ctx, interval, hup, func() error { return h.reload(ctx, true, nil) }, onError)
}
