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
)

// ServerHotReloader owns the controller's live credentials. Only key hashes
// and the contents of the pinned leaf/key files are reloadable, not trust
// roots, listener settings, the controller role, or cluster topology.
type ServerHotReloader struct {
	Cert *core.CertReloader
	Keys *core.APIKeySet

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
	cfg.hot = h
	return h, nil
}

// ValidAPIKey rejects ambiguous headers before consulting the atomic key pair.
func (h *ServerHotReloader) ValidAPIKey(values []string) bool {
	return len(values) == 1 && h.Keys.Authorize(values[0])
}

func (h *ServerHotReloader) Reload() error {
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
	if _, err := NormalizeConfigFields(cfg); err != nil {
		return errors.New("invalid controller reload configuration")
	}
	if h.Cert != nil {
		if err := h.Cert.Reload(); err != nil {
			return err
		}
	}
	return h.Keys.ReloadFromHashes(cfg.APIKeySHA256, cfg.PreviousAPIKeySHA256)
}

func (h *ServerHotReloader) Watch(ctx context.Context, interval time.Duration, hup <-chan os.Signal, onError func(error)) {
	core.WatchReload(ctx, interval, hup, h.Reload, onError)
}
