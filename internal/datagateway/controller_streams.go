package datagateway

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

const (
	identityLKG = "identity-lkg.json"
	policyLKG   = "policy-lkg.json"
)

type gatewayPolicy struct {
	data      Handler
	tcpDomain string
	revision  uint64
}

type controllerStreams struct {
	transport *http.Transport
	urls      []string
	roles     []controlstreams.RoleIdentity
	keys      atomic.Pointer[map[string]string]
	lkgDir    string
	base      HandlerOptions
	tcpBase   string
}

func (g *Gateway) configureControllerStreams(cfg Config, base HandlerOptions, tcpBase string) error {
	transport, err := nodeagent.ControllerTransport(cfg.TLS, cfg.GatewayIdentity, g.controllerMatches)
	if err != nil {
		return err
	}
	// Reauthenticate each poll. A concurrent long poll can still outlive its
	// peer's authorization, so Watch also checks the role at response time.
	transport.DisableKeepAlives = true
	base.AllowedWebSocketOrigins = g.data.policy.AllowedWebSocketOrigins
	g.control = &controllerStreams{
		transport: transport, urls: slices.Clone(cfg.ControlPlaneURLs), roles: slices.Clone(cfg.ControllerIdentities),
		lkgDir: cfg.LKGDir, base: base, tcpBase: tcpBase,
	}
	keys := maps.Clone(cfg.StreamVerifyKeys)
	g.control.keys.Store(&keys)
	if cfg.LKGDir == "" {
		return nil
	}
	if err := restoreLKG(cfg.LKGDir, identityLKG, g.installIdentity); err != nil {
		return err
	}
	return restoreLKG(cfg.LKGDir, policyLKG, g.installPolicy)
}

func restoreLKG[T any](dir, name string, install func(T, bool) error) error {
	var snapshot T
	err := controlstreams.LoadLKG(dir, name, &snapshot)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = install(snapshot, false)
	}
	if err != nil {
		return fmt.Errorf("load gateway %s: %w", name, err)
	}
	return nil
}

func (g *Gateway) startControllerStreams(ctx context.Context, streams *sync.WaitGroup) {
	tr := g.control.transport
	streams.Go(func() {
		controlstreams.Watch(ctx, tr, g.controllerURLs, "/internal/streams/identity/watch", g.identityRevision, func(body []byte) error {
			var s controlstreams.IdentityTopologySnapshot
			if err := json.Unmarshal(body, &s); err != nil {
				return err
			}
			return g.installIdentity(s, true)
		}, nil, g.controllerMatches)
	})
	streams.Go(func() {
		path := "/internal/streams/policy?nodeId=" + url.QueryEscape(g.clientConfig.GatewayIdentity)
		controlstreams.Watch(ctx, tr, g.controllerURLs, path, func() uint64 { return g.policy.Load().revision }, func(body []byte) error {
			var p controlstreams.PolicyBundle
			if err := json.Unmarshal(body, &p); err != nil {
				return err
			}
			return g.installPolicy(p, true)
		}, nil, g.controllerMatches)
	})
}

func (g *Gateway) controllerURLs() []string {
	if current := g.directory.Load(); current != nil {
		if current.identity != nil {
			return current.identity.ControlPlaneURLs
		}
		return g.control.urls
	}
	return nil
}

func (g *Gateway) identityRevision() uint64 {
	if current := g.directory.Load(); current != nil && current.identity != nil {
		return current.identity.Revision
	}
	return 0
}

func (g *Gateway) controllerMatches(cert *x509.Certificate) bool {
	if cert == nil || cert.Subject.CommonName == g.clientConfig.GatewayIdentity {
		return false
	}
	if current := g.directory.Load(); current != nil {
		if current.identity != nil {
			return current.identity.ControllerMatches(cert)
		}
		return controlstreams.Matches(g.control.roles, cert)
	}
	return false
}

// ReloadStreamVerifyKeys refreshes local trust without changing the directory
// mode, controller topology, or the active identity snapshot.
func (g *Gateway) ReloadStreamVerifyKeys(cfg Config) error {
	if cfg.ClusterID != g.clientConfig.ClusterID || cfg.GatewayIdentity != g.clientConfig.GatewayIdentity {
		return errors.New("wrong gateway reload target")
	}
	if (g.control != nil) != (cfg.DirectoryMode == "controller") || g.control == nil && len(cfg.StreamVerifyKeys) != 0 {
		return errors.New("changing signed identity stream mode requires restart")
	}
	if g.control == nil {
		return nil
	}
	if err := controlstreams.ValidateVerifyKeys(cfg.StreamVerifyKeys); err != nil {
		return err
	}
	// Trust changes and signed directory installs share one serialization point.
	g.directoryMu.Lock()
	defer g.directoryMu.Unlock()
	if !maps.Equal(*g.control.keys.Load(), cfg.StreamVerifyKeys) {
		keys := maps.Clone(cfg.StreamVerifyKeys)
		g.control.keys.Store(&keys)
	}
	return nil
}

func (g *Gateway) identityFresh(state *directoryState) bool {
	return g.control == nil || state != nil && state.identity != nil && time.Now().Before(state.expiresAt)
}

func (g *Gateway) installIdentity(snapshot controlstreams.IdentityTopologySnapshot, persist bool) error {
	g.directoryMu.Lock()
	defer g.directoryMu.Unlock()
	old := g.directory.Load()
	if old == nil {
		return errors.New("gateway is closed")
	}
	keys, cluster := *g.control.keys.Load(), g.clientConfig.ClusterID
	now := time.Now()
	var err error
	if persist {
		err = snapshot.VerifyFresh(keys, cluster, now, controlstreams.MaxClockSkew, controlstreams.IdentitySnapshotTTL)
	} else {
		err = snapshot.Verify(keys, cluster)
	}
	if err != nil {
		return err
	}
	if err := validateGatewayControllers(snapshot.ControlPlaneURLs, snapshot.ControllerIdentities, g.clientConfig.GatewayIdentity); err != nil {
		return err
	}
	if old.identity != nil && snapshot.Revision <= old.identity.Revision {
		return errors.New("stale gateway identity revision")
	}

	next := &directoryState{identity: &snapshot}
	var allowed func(*x509.Certificate) bool
	// An authentic LKG may still supply reconnect metadata after its
	// routing authority expires or if the local clock has moved backwards.
	expiry := snapshot.EffectiveExpiresAt(controlstreams.IdentitySnapshotTTL)
	if !snapshot.IssuedAt.After(now.Add(controlstreams.MaxClockSkew)) && now.Before(expiry) {
		next.expiresAt = expiry
		nodes := make([]Node, 0, len(snapshot.NodeDirectory))
		for _, row := range snapshot.NodeDirectory {
			nodes = append(nodes, Node{ID: row.NodeID, Incarnation: row.Incarnation, Identity: row.Identity, URL: row.URL})
		}
		next.nodes, err = validateNodes(nil, nodes, cluster, g.clientConfig.GatewayIdentity)
		if err != nil {
			return err
		}
		reuse := old.nodes
		if !g.identityFresh(old) || !sameNodePeerPolicy(old.identity, &snapshot) {
			reuse = nil
		}
		allowed = nodePeerPolicy(snapshot)
		if err := g.prepareNodes(reuse, next.nodes, allowed); err != nil {
			return err
		}
	}
	if persist && g.control.lkgDir != "" {
		if err := controlstreams.SaveLKG(g.control.lkgDir, identityLKG, snapshot); err != nil {
			next.nodes.closeExcept(old.nodes)
			return err
		}
	}
	return g.publishIdentity(old, next, allowed)
}

// Expiration never waits on TLS material or the LKG write. The CAS prevents an
// old timer from clearing a newer directory even when its callback has started.
func (g *Gateway) expireIdentity(state *directoryState) {
	if g.directory.Load() == state && g.directory.CompareAndSwap(state, &directoryState{identity: state.identity}) {
		state.nodes.closeExcept(nil)
	}
}

func (g *Gateway) stopIdentityExpiry() {
	if g.identityExpiry != nil {
		g.identityExpiry.Stop()
		g.identityExpiry = nil
	}
}

// installIdentity holds directoryMu; the expiry callback is the only concurrent
// publisher. A client retired during installation must not be reused.
func (g *Gateway) publishIdentity(old, next *directoryState, allowed func(*x509.Certificate) bool) error {
	if !next.expiresAt.IsZero() && !g.identityFresh(next) {
		next.nodes.closeExcept(old.nodes)
		next.nodes, next.expiresAt = nil, time.Time{}
	}
	if !old.expiresAt.IsZero() && !g.identityFresh(old) {
		g.expireIdentity(old)
	}
	if !g.directory.CompareAndSwap(old, next) {
		for tag, entry := range next.nodes {
			if entry.client == old.nodes[tag].client {
				entry.client = nil
				next.nodes[tag] = entry
			}
		}
		if err := g.prepareNodes(nil, next.nodes, allowed); err != nil {
			return err
		}
		g.directory.Store(next)
	} else {
		old.nodes.closeExcept(next.nodes)
	}
	g.stopIdentityExpiry()
	if !next.expiresAt.IsZero() {
		g.identityExpiry = time.AfterFunc(time.Until(next.expiresAt), func() { g.expireIdentity(next) })
	}
	return nil
}

func sameNodePeerPolicy(old, next *controlstreams.IdentityTopologySnapshot) bool {
	if old == nil || !slices.Equal(old.RevokedSerials, next.RevokedSerials) ||
		!slices.Equal(old.ControllerIdentities, next.ControllerIdentities) ||
		!slices.Equal(old.DataGatewayIdentities, next.DataGatewayIdentities) {
		return false
	}
	if old.MetricsIdentity == nil || next.MetricsIdentity == nil {
		return old.MetricsIdentity == next.MetricsIdentity
	}
	return *old.MetricsIdentity == *next.MetricsIdentity
}

func nodePeerPolicy(s controlstreams.IdentityTopologySnapshot) func(*x509.Certificate) bool {
	// Capture only the peer rules, not the entire directory on each client.
	peer := controlstreams.IdentityTopologySnapshot{
		ControllerIdentities: s.ControllerIdentities, DataGatewayIdentities: s.DataGatewayIdentities,
		MetricsIdentity: s.MetricsIdentity, RevokedSerials: s.RevokedSerials,
	}
	return func(cert *x509.Certificate) bool {
		return !peer.Revoked(cert) && !controlstreams.Matches(peer.ControllerIdentities, cert) &&
			!controlstreams.Matches(peer.DataGatewayIdentities, cert) && (peer.MetricsIdentity == nil || !peer.MetricsIdentity.Matches(cert))
	}
}

func (g *Gateway) installPolicy(p controlstreams.PolicyBundle, persist bool) error {
	if err := controlstreams.ValidatePolicy(p); err != nil {
		return err
	}
	if p.ClusterID != g.clientConfig.ClusterID || !p.Scope.Matches(g.clientConfig.GatewayIdentity, nil) {
		return errors.New("gateway policy has the wrong cluster or scope")
	}
	if p.Revision <= g.policy.Load().revision {
		return errors.New("stale gateway policy revision")
	}
	base := g.control.base
	domain := g.control.tcpBase
	if d := p.DataPlane; d != nil {
		if d.SandboxDomain != nil {
			base.SandboxDomain = *d.SandboxDomain
		}
		if d.TCPDomain != nil {
			domain = *d.TCPDomain
		}
		if d.PublicAppPorts != nil {
			base.PublicAppPorts = d.PublicAppPorts
		}
		if d.AllowedWebSocketOrigins != nil {
			base.AllowedWebSocketOrigins = d.AllowedWebSocketOrigins
		}
	}
	data := g.data.WithPolicy(base)
	if data.invalid {
		return errors.New("invalid gateway data-plane policy")
	}
	if domain == "" {
		domain = data.policy.SandboxDomain
	}
	if g.tcpListen != "" && domain != "" {
		var err error
		domain, err = NormalizeTCPDomain(domain)
		if err != nil {
			return err
		}
	}
	if persist && g.control.lkgDir != "" {
		if err := controlstreams.SaveLKG(g.control.lkgDir, policyLKG, p); err != nil {
			return err
		}
	}
	g.policy.Store(&gatewayPolicy{data: data, tcpDomain: domain, revision: p.Revision})
	return nil
}
