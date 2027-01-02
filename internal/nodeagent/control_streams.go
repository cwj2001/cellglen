package nodeagent

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/egressbroker"
)

const (
	identityFile = "identity-lkg.json"
	policyFile   = "policy-lkg.json"
)

type peerRole uint8

const (
	roleController peerRole = iota
	roleDataGateway
	roleMetrics
)

type agentStreams struct {
	identityMu  sync.Mutex // Serializes trust reload with verification and identity installation.
	identity    atomic.Pointer[controlstreams.IdentityTopologySnapshot]
	verifyKeys  atomic.Pointer[map[string]string] // Nil when signed identity streams are disabled.
	nextURL     atomic.Uint64
	verifiedURL atomic.Uint64 // Preferred volume RPC origin, selected by heartbeat or catalog recovery.
	policyMu    sync.Mutex
	policy      atomic.Pointer[controlstreams.PolicyBundle]
	ack         atomic.Pointer[controlstreams.PolicyACK]
}

func bootstrapIdentity(c Config) controlstreams.IdentityTopologySnapshot {
	s := controlstreams.IdentityTopologySnapshot{ClusterID: c.ClusterID, ControlPlaneURLs: c.ControlPlaneURLs, ControllerIdentities: controlstreams.Controllers(c.ControllerIdentity, c.ControllerIdentities)}
	for _, cn := range c.DataGatewayIdentities {
		s.DataGatewayIdentities = append(s.DataGatewayIdentities, controlstreams.RoleIdentity{CommonName: cn})
	}
	if c.MetricsIdentity != "" {
		s.MetricsIdentity = &controlstreams.RoleIdentity{CommonName: c.MetricsIdentity}
	}
	return s
}

func newAgentStreams(c Config) *agentStreams {
	s := new(agentStreams)
	identity := bootstrapIdentity(c)
	s.identity.Store(&identity)
	if len(c.StreamVerifyKeys) != 0 {
		keys := maps.Clone(c.StreamVerifyKeys)
		s.verifyKeys.Store(&keys)
	}
	return s
}

func (s *agentStreams) controllerMatches(cert *x509.Certificate) bool {
	return s.identity.Load().ControllerMatches(cert)
}

func (a *Agent) peerMatchesRole(cert *x509.Certificate, role peerRole) bool {
	if cert == nil || cert.Subject.CommonName == a.cfg.ID {
		return false
	}
	var s *controlstreams.IdentityTopologySnapshot
	if a.streams != nil {
		s = a.streams.identity.Load()
	} else {
		bootstrap := bootstrapIdentity(a.cfg)
		s = &bootstrap
	}
	if s.Revoked(cert) {
		return false
	}
	switch role {
	case roleController:
		return s.ControllerMatches(cert)
	case roleDataGateway:
		return controlstreams.Matches(s.DataGatewayIdentities, cert) && !controlstreams.Matches(s.ControllerIdentities, cert) && (s.MetricsIdentity == nil || !s.MetricsIdentity.Matches(cert))
	case roleMetrics:
		return s.MetricsIdentity != nil && s.MetricsIdentity.Matches(cert) && !controlstreams.Matches(s.ControllerIdentities, cert) && !controlstreams.Matches(s.DataGatewayIdentities, cert)
	}
	return false
}

func (a *Agent) installIdentity(ctx context.Context, next controlstreams.IdentityTopologySnapshot, persist bool) error {
	s := a.streams
	s.identityMu.Lock()
	defer s.identityMu.Unlock()
	keys := s.verifyKeys.Load()
	if keys == nil {
		return errors.New("signed identity stream is disabled")
	}
	var verifyErr error
	if persist {
		verifyErr = next.VerifyFresh(*keys, a.cfg.ClusterID, time.Now(), controlstreams.MaxClockSkew, controlstreams.IdentitySnapshotTTL)
	} else {
		verifyErr = next.Verify(*keys, a.cfg.ClusterID)
	}
	if verifyErr != nil {
		return verifyErr
	}
	if next.Revision <= s.identity.Load().Revision || len(next.ControllerIdentities) == 0 || len(next.ControlPlaneURLs) == 0 || controlstreams.AllowsName(next.ControllerIdentities, a.cfg.ID) || controlstreams.AllowsName(next.DataGatewayIdentities, a.cfg.ID) || next.MetricsIdentity != nil && next.MetricsIdentity.CommonName == a.cfg.ID {
		return errors.New("stale or invalid identity snapshot")
	}
	// A verified fence must not wait on local persistence or DNS. Keep the
	// management plane available for Info and explicit admission refusals.
	fenced := next.FencedIncarnations[a.cfg.ID] == a.Incarnation()
	if fenced {
		a.selfFence()
	}
	if persist {
		if err := controlstreams.SaveLKG(a.cfg.LKGDir, identityFile, next); err != nil {
			return err
		}
	}
	if err := a.protectBrokerControlURLs(ctx, next.ControlPlaneURLs); err != nil {
		return err
	}
	s.identity.Store(&next)
	if a.heartbeatTransport != nil {
		a.heartbeatTransport.CloseIdleConnections()
	}
	if fenced {
		return errControllerNodeFenced
	}
	return nil
}

func (a *Agent) validateStreamPolicy(p controlstreams.PolicyBundle) error {
	if p.ClusterID != a.cfg.ClusterID || !p.Scope.Matches(a.cfg.ID, nil) {
		return errors.New("wrong policy target")
	}
	if err := controlstreams.ValidatePolicy(p); err != nil {
		return err
	}
	return ValidateRuntimePolicy(p)
}

func (a *Agent) restoreStreamGrants(ctx context.Context) error {
	var fenced string
	err := a.journal.db.QueryRow(`SELECT value FROM authority WHERE key='fenced_incarnation'`).Scan(&fenced)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if fenced == a.Incarnation() {
		a.fencedPersisted.Store(true)
		a.selfFenceNode(ErrorCodeNodeIncarnationFenced)
		return errControllerNodeFenced
	}
	if keys := a.streams.verifyKeys.Load(); keys != nil {
		// Embedded configurations do not go through remote bootstrap validation.
		if a.local {
			if err := controlstreams.ValidateVerifyKeys(*keys); err != nil {
				return err
			}
		}
		var next controlstreams.IdentityTopologySnapshot
		if err := controlstreams.LoadLKG(a.cfg.LKGDir, identityFile, &next); err == nil {
			if err := a.installIdentity(ctx, next, false); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	var p controlstreams.PolicyBundle
	if err := controlstreams.LoadLKG(a.cfg.LKGDir, policyFile, &p); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := a.validateStreamPolicy(p); err != nil {
		return err
	}
	if err := a.egressBroker.broker.ReplaceDynamicRoutes(p.Routes()); err != nil {
		return err
	}
	a.streams.policy.Store(&p)
	return nil
}

func (a *Agent) restoreStreamRuntime() error {
	p := a.streams.policy.Load()
	if p == nil {
		return nil
	}
	commit, _, err := a.prepareRuntimePolicy(*p, nil)
	if err != nil {
		return err
	}
	commit()
	a.streams.ack.Store(&controlstreams.PolicyACK{Revision: p.Revision, AppliedRevision: p.Revision, Status: "disconnected_lkg"})
	return nil
}

func (s *agentStreams) revision() uint64 {
	if p := s.policy.Load(); p != nil {
		return p.Revision
	}
	return 0
}

func (a *Agent) applyStreamPolicy(p controlstreams.PolicyBundle) error {
	s := a.streams
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	previous := s.revision()
	if p.Revision <= previous {
		return errors.New("stale policy revision")
	}
	reject := func(reason string) error {
		s.ack.Store(&controlstreams.PolicyACK{Revision: p.Revision, AppliedRevision: previous, Status: "rejected_lkg", Reason: reason})
		return errors.New(reason)
	}
	if err := a.validateStreamPolicy(p); err != nil {
		return reject("invalid_policy")
	}
	routes, err := a.egressBroker.broker.PrepareDynamicRoutes(p.Routes())
	if err != nil {
		return reject("invalid_routes")
	}
	commit, abort, err := a.prepareRuntimePolicy(p, nil)
	if err != nil {
		return reject("invalid_runtime")
	}
	if err := controlstreams.SaveLKG(a.cfg.LKGDir, policyFile, p); err != nil {
		abort()
		return reject("lkg_unavailable")
	}
	routes()
	commit()
	s.policy.Store(&p)
	s.ack.Store(&controlstreams.PolicyACK{Revision: p.Revision, AppliedRevision: p.Revision, Status: "applied"})
	return nil
}

// ReloadEmbeddedPolicy keeps the embedded agent's local paths and custody.
// StandbyPool and EnableRangeUFFDRestore remain pinned to startup.
func (a *Agent) ReloadEmbeddedPolicy(next Config) error {
	if !a.local {
		return errors.New("embedded policy requires local execution")
	}
	c := a.cfg
	c.EgressBroker, c.PublicAppPorts = next.EgressBroker, next.PublicAppPorts
	c.MaxInstances, c.MaxAsyncQueued = next.MaxInstances, next.MaxAsyncQueued
	c.MaxConcurrentGuestRequests, c.AutoPauseRetentionSeconds = next.MaxConcurrentGuestRequests, next.AutoPauseRetentionSeconds
	c.SandboxMetrics, c.NodeResources.StartupOverflow = next.SandboxMetrics, next.NodeResources.StartupOverflow
	c.BalloonReclaim, c.TieredDemotion = next.BalloonReclaim, next.TieredDemotion
	return a.reloadLocalPolicy(c, false)
}

func (a *Agent) validateVerifyKeyReload(c Config) error {
	if c.ID != a.cfg.ID || c.ClusterID != a.cfg.ClusterID {
		return errors.New("wrong node reload target")
	}
	if a.streams.verifyKeys.Load() != nil {
		return controlstreams.ValidateVerifyKeys(c.StreamVerifyKeys)
	}
	if len(c.StreamVerifyKeys) != 0 {
		return errors.New("enabling signed identity streams requires restart")
	}
	return nil
}

func (s *agentStreams) publishVerifyKeys(keys map[string]string) {
	if len(keys) == 0 {
		return
	}
	s.identityMu.Lock()
	defer s.identityMu.Unlock()
	if !maps.Equal(*s.verifyKeys.Load(), keys) {
		cloned := maps.Clone(keys)
		s.verifyKeys.Store(&cloned)
	}
}

// ReloadStreamVerifyKeys refreshes only the local trust roots, not host policy.
func (a *Agent) ReloadStreamVerifyKeys(c Config) error {
	if err := a.validateVerifyKeyReload(c); err != nil {
		return err
	}
	a.streams.publishVerifyKeys(c.StreamVerifyKeys)
	return nil
}

// ReloadLocalPolicy refreshes host policy and local trust without changing the
// controller cursors or replacing a signed identity with static configuration.
func (a *Agent) ReloadLocalPolicy(c Config) error {
	if err := a.validateVerifyKeyReload(c); err != nil {
		return err
	}
	return a.reloadLocalPolicy(c, true)
}

func (a *Agent) reloadLocalPolicy(c Config, reloadTrust bool) error {
	c, err := NormalizeConfigFields(c, a.local)
	if err != nil {
		return err
	}
	s := a.streams
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	var routes []egressbroker.CredentialRouteConfig
	if c.EgressBroker != nil {
		routes = c.EgressBroker.Routes
	}
	publish, err := a.egressBroker.broker.PrepareLocalRoutes(routes)
	if err != nil {
		return err
	}
	commit, _, err := a.prepareRuntimePolicy(controlstreams.PolicyBundle{}, &c)
	if err != nil {
		return err
	}
	publish()
	commit()
	if reloadTrust {
		s.publishVerifyKeys(c.StreamVerifyKeys)
	}
	return nil
}

// ApplyStreamPolicy uses the same owner fence as all other mutation RPCs.
func (m *serviceMethods) ApplyStreamPolicy(ctx context.Context, p controlstreams.PolicyBundle) error {
	_, err := m.invoke(ctx, streamPolicyCommand(p))
	return err
}

func streamPolicyCommand(p controlstreams.PolicyBundle) command {
	return command{Operation: "applyStreamPolicy", StreamPolicy: &p}
}

// StreamPolicyRPCSize includes the exact command envelope sent by the client.
func StreamPolicyRPCSize(p controlstreams.PolicyBundle) (int, error) {
	data, err := json.Marshal(streamPolicyCommand(p))
	return len(data), err
}

func ValidateStreamPolicyRPCSize(p controlstreams.PolicyBundle) error {
	size, err := StreamPolicyRPCSize(p)
	if err != nil {
		return err
	}
	if size > controlstreams.MaxBytes {
		return errors.New("effective policy exceeds the command body limit")
	}
	return nil
}

func (a *Agent) watchStreams(ctx context.Context) {
	s := a.streams
	urls := func() []string { return s.identity.Load().ControlPlaneURLs }
	if s.verifyKeys.Load() != nil {
		a.wg.Go(func() {
			controlstreams.Watch(ctx, a.heartbeatTransport, urls, "/internal/streams/identity/watch", func() uint64 { return s.identity.Load().Revision }, func(raw []byte) error {
				var next controlstreams.IdentityTopologySnapshot
				if err := json.Unmarshal(raw, &next); err != nil {
					return err
				}
				return a.installIdentity(ctx, next, true)
			}, nil, s.controllerMatches)
		})
	}
	a.wg.Go(func() {
		controlstreams.Watch(ctx, a.heartbeatTransport, urls, "/internal/streams/policy?nodeId="+url.QueryEscape(a.cfg.ID), s.revision, func(raw []byte) error {
			p, err := controlstreams.DecodePolicy(raw, false)
			if err != nil {
				return err
			}
			return a.applyStreamPolicy(p)
		}, s.setPolicyConnectionState, s.controllerMatches)
	})
}

func (s *agentStreams) setPolicyConnectionState(connected bool) {
	old := s.ack.Load()
	if old == nil {
		return
	}
	var status string
	switch {
	case connected && old.Status == "disconnected_lkg":
		status = "applied"
	case !connected && old.Status == "applied":
		status = "disconnected_lkg"
	default:
		return
	}
	next := *old
	next.Status = status
	s.ack.CompareAndSwap(old, &next)
}

type controllerCredentials struct {
	streams *agentStreams
	client  *http.Client
}

func (p controllerCredentials) Resolve(ctx context.Context, q egressbroker.CredentialRequest) (egressbroker.Credential, error) {
	membership := p.streams.identity.Load()
	for _, origin := range membership.ControlPlaneURLs {
		cred, err := egressbroker.ResolveControllerCredential(ctx, p.client, origin, q)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if membership != p.streams.identity.Load() || !cred.ExpiresAt.After(time.Now()) {
			clear(cred.HeaderValue)
			break
		}
		return cred, nil
	}
	return egressbroker.Credential{}, egressbroker.ErrCredentialProviderUnavailable
}

func (a *Agent) sendHeartbeat(parent context.Context, body []byte) {
	a.mu.Lock()
	bootVerify := a.bootFencePending
	a.mu.Unlock()
	s := a.streams
	urls := s.identity.Load().ControlPlaneURLs
	start := s.nextURL.Add(1) - 1
	client := http.Client{Transport: a.heartbeatTransport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	for i := range urls {
		index := (start + uint64(i)) % uint64(len(urls))
		u := strings.TrimSuffix(urls[index], "/") + "/internal/nodes/heartbeat"
		attempt, stop := context.WithTimeout(ctx, 10*time.Second/time.Duration(len(urls)))
		r, err := http.NewRequestWithContext(attempt, http.MethodPost, u, bytes.NewReader(body))
		if err != nil {
			stop()
			return
		}
		r.Header.Set("Content-Type", "application/json")
		headers(r, a.cfg.ID, a.Incarnation(), a.cfg.ClusterID, 0)
		if bootVerify {
			r.Header.Set(HeaderBootVerify, "1")
		}
		res, err := client.Do(r)
		if err != nil {
			stop()
			if ctx.Err() != nil {
				return
			}
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(res.Body, 4097))
		res.Body.Close()
		stop()
		if controlstreams.Retryable(res.StatusCode) {
			continue
		}
		if res.TLS == nil || len(res.TLS.PeerCertificates) == 0 || !s.controllerMatches(res.TLS.PeerCertificates[0]) {
			return
		}
		if res.StatusCode == http.StatusOK {
			s.verifiedURL.Store(index)
			if bootVerify && a.clearBootFenceVerification(ctx) {
				slog.InfoContext(ctx, "node boot fence verification succeeded; admission reopened", "nodeID", a.cfg.ID)
			}
		} else if readErr == nil && len(data) <= 4096 && parseHeartbeatFence(res.StatusCode, data, a.cfg.ID, a.Incarnation()) {
			a.selfFence()
		}
		return
	}
}

// All controller fence sources share teardown and retryable persistence.
func (a *Agent) selfFence() {
	a.selfFenceNode(ErrorCodeNodeIncarnationFenced)
}
