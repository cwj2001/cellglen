package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/sharedfs"
)

// ServerHotReloader owns the controller's live credentials. Only key hashes
// and the contents of the pinned leaf/key files are reloadable, not trust
// roots, listener settings, the controller role, or cluster topology.
type ServerHotReloader struct {
	Cert    *core.CertReloader
	Keys    *core.APIKeySet
	tcpCert *core.CertReloader

	mu                      sync.Mutex
	path, cluster, identity string
}

// NewServerHotReloader binds the shared leaf before New constructs the node
// transports. The listener obtains that same leaf through Server.TLSConfig.
func NewServerHotReloader(path string, cfg *Config) (*ServerHotReloader, error) {
	keys, err := core.NewAPIKeySet(cfg.APIKeySHA256, cfg.PreviousAPIKeySHA256)
	if err != nil {
		return nil, err
	}
	h := &ServerHotReloader{Keys: keys, path: path, cluster: cfg.ClusterID, identity: cfg.ControllerIdentity}
	if cfg.TLS != nil {
		files := *cfg.TLS
		h.Cert, err = nodeagent.NewReloaderTLS(&files, cfg.ControllerIdentity)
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
	return h.reload(nil)
}

// ReloadLocalConfig is the controller's SIGHUP path. Periodic credential
// rotation never scans exports, and remote nodes own their own host policies.
func (s *Server) ReloadLocalConfig() error {
	if s.cfg.hot == nil {
		return errors.New("controller hot reload unavailable")
	}
	if len(s.cfg.Nodes) != 0 || s.cfg.NodeRegistry.enabled() {
		return s.cfg.hot.Reload()
	}
	return s.cfg.hot.reload(s.reloadSharedFS)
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

func (h *ServerHotReloader) reload(reloadExports func(*sharedfs.Config) error) error {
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
	if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF || cfg.ClusterID != h.cluster || cfg.ControllerIdentity != h.identity || (cfg.TLS != nil) != (h.Cert != nil) {
		return errors.New("invalid controller reload configuration")
	}
	// Normalize validates both hashes before any credential is published.
	if _, err := NormalizeConfigFields(cfg); err != nil || reloadExports != nil && (len(cfg.Nodes) != 0 || cfg.NodeRegistry.enabled()) {
		return errors.New("invalid controller reload configuration")
	}
	var tcpErr error
	if h.tcpCert != nil {
		tcpErr = h.tcpCert.Reload()
	}
	if h.Cert != nil {
		if err := h.Cert.Reload(); err != nil {
			return errors.Join(err, tcpErr)
		}
	}
	keyErr := h.Keys.ReloadFromHashes(cfg.APIKeySHA256, cfg.PreviousAPIKeySHA256)
	var exportErr error
	if reloadExports != nil {
		exportErr = reloadExports(cfg.Worker.SharedFS)
	}
	return errors.Join(keyErr, tcpErr, exportErr)
}

func (h *ServerHotReloader) Watch(ctx context.Context, interval time.Duration, hup <-chan os.Signal, onError func(error)) {
	core.WatchReload(ctx, interval, hup, h.Reload, onError)
}
