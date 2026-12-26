package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/sharedfs"
)

// ServerHotReloader pins the cluster and listener paths. Each controller
// identity transition must be authorized by the previous validated role set.
// Only an explicit signal reloads the local data-plane and governance fields.
type ServerHotReloader struct {
	Cert    *core.CertReloader
	Keys    *core.APIKeySet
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
	return h.reload(true, nil)
}

// ReloadCredentials rotates credentials, including the locally configured
// stream signer, without applying mounted roles or operator policy.
func (s *Server) ReloadCredentials() error {
	if s.cfg.hot == nil {
		return errors.New("controller hot reload unavailable")
	}
	return errors.Join(s.reloadVault(), s.cfg.hot.reload(false, func(cfg Config) error {
		return s.reloadIdentity(context.Background(), &cfg, false)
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
	return errors.Join(s.reloadVault(), s.cfg.hot.reload(true, func(cfg Config) error {
		remote := len(s.cfg.Nodes) != 0 || s.cfg.NodeRegistry.enabled()
		if remote != (len(cfg.Nodes) != 0 || cfg.NodeRegistry.enabled()) {
			return errors.New("controller topology change requires explicit publication")
		}
		// Stream 1 is never gated on preparing or applying Stream 2.
		identityErr := s.refreshIdentity(context.Background(), &cfg)
		s.policyStream.writer.Lock()
		defer s.policyStream.writer.Unlock()
		commit, abort, err := s.prepareControllerPolicy(controlstreams.PolicyBundle{}, &cfg, nil)
		if err != nil {
			return errors.Join(identityErr, err)
		}
		if !remote {
			if err := s.reloadSharedFS(cfg.Worker.SharedFS); err != nil {
				abort()
				return errors.Join(identityErr, err)
			}
			s.router.mu.RLock()
			a := s.router.byID["local"].service.(*nodeagent.Agent)
			s.router.mu.RUnlock()
			if err := a.ReloadEmbeddedPolicy(nodeagent.Config{EgressBroker: cfg.EgressBroker, PublicAppPorts: cfg.PublicAppPorts, MaxInstances: cfg.MaxInstances, MaxAsyncQueued: cfg.MaxAsyncQueued, MaxConcurrentGuestRequests: cfg.MaxConcurrentGuestRequests, AutoPauseRetentionSeconds: cfg.AutoPauseRetentionSeconds, SandboxMetrics: cfg.SandboxMetrics, NodeResources: cfg.NodeResources}); err != nil {
				abort()
				return errors.Join(identityErr, err)
			}
		}
		commit()
		return identityErr
	}))
}

func (s *Server) reloadSharedFS(cfg *sharedfs.Config) error {
	s.router.mu.RLock()
	n := s.router.byID["local"]
	s.router.mu.RUnlock()
	if n == nil {
		return errors.New("local execution node unavailable")
	}
	agent, ok := n.service.(*nodeagent.Agent)
	if !ok {
		return errors.New("local execution agent unavailable")
	}
	if err := agent.ReloadSharedFS(cfg); err != nil {
		return err
	}
	// Supersede any pre-reload observation. A later generation wins as usual.
	if start, ok := s.router.beginObservation(n); ok {
		info, err := agent.Info(context.Background())
		if err != nil {
			s.router.observationFailed(n, start)
			return err
		}
		s.router.recordObservation(n, info, s.cfg.ClusterID, start)
	}
	return nil
}

func (h *ServerHotReloader) reload(rotateRoles bool, reloadPolicy func(Config) error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	data, err := core.ReadPrivateReloadFile(h.path)
	if err != nil {
		return errors.New("cannot read private controller configuration")
	}
	defer clear(data)
	var cfg Config
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF || cfg.ClusterID != h.cluster || (cfg.TLS != nil) != (h.Cert != nil) {
		return errors.New("invalid controller reload configuration")
	}
	// Normalize validates both hashes before any credential is published.
	cfg, err = NormalizeConfigFields(cfg)
	previous := h.roles.Load()
	if err != nil || (len(previous.ControllerIdentities) != 0 || cfg.ControllerIdentity != "") &&
		!controlstreams.AllowsName(previous.ControllerIdentities, cfg.ControllerIdentity) {
		return errors.New("invalid controller reload configuration")
	}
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
			return errors.Join(err, tcpErr)
		}
	}
	keyErr := h.Keys.ReloadFromHashes(cfg.APIKeySHA256, cfg.PreviousAPIKeySHA256)
	var policyErr error
	if reloadPolicy != nil {
		policyErr = reloadPolicy(cfg)
	}
	return errors.Join(keyErr, tcpErr, policyErr)
}

func (h *ServerHotReloader) Watch(ctx context.Context, interval time.Duration, hup <-chan os.Signal, onError func(error)) {
	core.WatchReload(ctx, interval, hup, h.Reload, onError)
}
