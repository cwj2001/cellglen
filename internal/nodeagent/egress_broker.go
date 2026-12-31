package nodeagent

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/keyring"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

type slotBrokerListener interface {
	Addr() netip.AddrPort
	DropConnections()
	Close() error
}

type egressBrokerBinding struct {
	id        string
	slot      int
	receipt   firecracker.NetworkReceipt
	listener  slotBrokerListener
	caAttempt *brokerCAAttempt
}

type sandboxBrokerSession struct {
	sandboxID     string
	routes        []string
	grants        []egress.CredentialRouteGrant
	dynamicRoutes []egressbroker.DynamicRoute
	ca            *egressbroker.EphemeralCA
	placeholders  map[string]string
	staticEnvVars map[string]string
	envVars       map[string]string
	streamCtx     context.Context
	streamCancel  context.CancelFunc

	// Renewal scheduling and delivery are guarded by the runtime mutex.
	caBinding     *egressBrokerBinding
	caLoopStarted bool
	caPending     bool
	caAttempt     *brokerCAAttempt
}

func (s *sandboxBrokerSession) close() {
	s.closeWithCA(true)
}

func (s *sandboxBrokerSession) closeWithCA(closeCA bool) {
	if s == nil {
		return
	}
	if s.streamCancel != nil {
		s.streamCancel()
		s.streamCancel = nil
	}
	if closeCA && s.ca != nil {
		s.ca.Close()
		s.ca = nil
	}
	egressbroker.ClearDynamicRoutes(s.dynamicRoutes)
	s.dynamicRoutes = nil
	clear(s.placeholders)
	s.placeholders = nil
	clear(s.staticEnvVars)
	s.staticEnvVars = nil
	clear(s.envVars)
	s.envVars = nil
}

type egressBrokerRuntime struct {
	mu        sync.Mutex
	closed    bool
	closeOnce sync.Once
	broker    *egressbroker.Broker
	listeners map[string]*egressBrokerBinding
	sessions  map[string]*sandboxBrokerSession
	wg        sync.WaitGroup
	ctx       context.Context
	cancel    context.CancelFunc

	listen      func(slot int, maxInFlight int, tlsCfg *tls.Config, handler http.Handler) (slotBrokerListener, error)
	newCATimer  func(time.Duration) (<-chan time.Time, func())
	caPushSlots chan struct{}
}

var (
	defaultEgressBrokerListen   = listenSlotBroker
	defaultEgressBrokerResolver egressbroker.IPResolver
	defaultEgressBrokerDial     func(context.Context, string, string) (net.Conn, error)
)

func listenSlotBroker(slot int, maxInFlight int, tlsCfg *tls.Config, handler http.Handler) (slotBrokerListener, error) {
	binding, err := firecracker.SlotBrokerBindingFor(slot)
	if err != nil {
		return nil, err
	}
	return egressbroker.ListenSlot(egressbroker.SlotBrokerListenerConfig{
		ListenAddr:  binding.ListenAddr,
		BindDevice:  binding.Device,
		PinnedPeer:  binding.PeerAddr,
		TLSConfig:   tlsCfg,
		Handler:     handler,
		MaxInFlight: maxInFlight,
	})
}

func (a *Agent) brokerControlURLs() []string {
	if len(a.cfg.ControlPlaneURLs) != 0 {
		return a.cfg.ControlPlaneURLs
	}
	if a.cfg.ControlPlaneURL != "" {
		return []string{a.cfg.ControlPlaneURL}
	}
	return nil
}

func exactBrokerAddress(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap().WithZone("")
	return netip.PrefixFrom(ip, ip.BitLen())
}

func brokerControlOrigins(urls []string) (addresses []netip.Prefix, hostnames []string, err error) {
	for _, raw := range urls {
		u, err := endpoint(raw)
		if err != nil {
			return nil, nil, err
		}
		host := u.Hostname()
		if ip, err := netip.ParseAddr(host); err == nil {
			if !ip.IsLoopback() {
				addresses = append(addresses, exactBrokerAddress(ip))
			}
		} else if !slices.Contains(hostnames, host) {
			hostnames = append(hostnames, host)
		}
	}
	return addresses, hostnames, nil
}

func protectBrokerControlOrigins(ctx context.Context, broker *egressbroker.Broker, urls []string, resolver egressbroker.IPResolver) error {
	prefixes, hosts, err := brokerControlOrigins(urls)
	if err != nil {
		return err
	}
	broker.ProtectControlAddresses(prefixes)
	broker.ProtectControlHosts(hosts)
	if len(hosts) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// Pin all returned addresses. Unavailable DNS must not prevent boot from
	// LKG or invalidate Stream 1, and the controller hostnames remain blocked.
	var wg sync.WaitGroup
	for _, host := range hosts {
		wg.Go(func() {
			addrs, _ := resolver.LookupNetIP(ctx, "ip", host)
			pins := make([]netip.Prefix, 0, len(addrs))
			for _, ip := range addrs {
				if ip.IsValid() && !ip.IsLoopback() {
					pins = append(pins, exactBrokerAddress(ip))
				}
			}
			broker.ProtectControlAddresses(pins)
		})
	}
	wg.Wait()
	return nil
}

func (a *Agent) protectBrokerControlURLs(ctx context.Context, urls []string) error {
	if b := a.egressBroker; b != nil && b.broker != nil {
		return protectBrokerControlOrigins(ctx, b.broker, urls, net.DefaultResolver)
	}
	return nil
}

func (a *Agent) brokerProtected() (hardProtected, topologyProtected []netip.Prefix, err error) {
	hardProtected, _, err = brokerControlOrigins(a.brokerControlURLs())
	if err != nil {
		return nil, nil, err
	}
	ifaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil, nil, fmt.Errorf("load credential broker host addresses: %w", err)
	}
	for _, addr := range ifaces {
		var raw net.IP
		switch a := addr.(type) {
		case *net.IPNet:
			raw = a.IP
		case *net.IPAddr:
			raw = a.IP
		}
		if ip, ok := netip.AddrFromSlice(raw); ok && !ip.Unmap().IsLoopback() {
			hardProtected = append(hardProtected, exactBrokerAddress(ip))
		}
	}
	source, ok := a.engine.(egressPolicySource)
	if !ok {
		return hardProtected, topologyProtected, nil
	}
	jail, hosts, err := source.EgressPolicy()
	if err != nil {
		return nil, nil, fmt.Errorf("load credential broker egress policy: %w", err)
	}
	top, err := jail.NetworkTopology(1, hosts)
	if err != nil {
		return nil, nil, fmt.Errorf("derive credential broker network topology: %w", err)
	}
	// Route-specific private exceptions cannot override the jail's slot or
	// control boundaries, even when the addresses are globally routed.
	hardProtected = append(hardProtected, top.SlotIsolation()...)
	hardProtected = append(hardProtected, jail.ControlCIDRs...)
	for _, ip := range top.ControlAddresses {
		hardProtected = append(hardProtected, exactBrokerAddress(ip))
	}
	for _, ip := range top.HostAddresses {
		if !ip.IsLoopback() {
			hardProtected = append(hardProtected, exactBrokerAddress(ip))
		}
	}
	topologyProtected = append(topologyProtected, jail.Egress.Protected...)
	return hardProtected, topologyProtected, nil
}

func (a *Agent) startEgressBroker(parent context.Context, ring *keyring.Ring) error {
	hardProt, topoProt, err := a.brokerProtected()
	if err != nil {
		return err
	}
	var cfg egressbroker.Config
	allowEmpty := true
	if a.cfg.EgressBroker != nil {
		cfg = *a.cfg.EgressBroker
		allowEmpty = false
	}
	provider := a.cfg.StreamCredentialProvider
	if a.heartbeatTransport != nil {
		provider = controllerCredentials{a.streams, &http.Client{Transport: a.heartbeatTransport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	}
	broker, err := egressbroker.NewBroker(cfg, egressbroker.Options{
		NodeID:            a.cfg.ID,
		ClusterID:         a.cfg.ClusterID,
		AuditSink:         a.recordBrokerAuditEvent,
		HardProtected:     hardProt,
		TopologyProtected: topoProt,
		Resolver:          defaultEgressBrokerResolver,
		DialContext:       defaultEgressBrokerDial,
		Clock:             a.wallTime,
		AllowEmptyRoutes:  allowEmpty,

		EnvelopeKeyring:          ring,
		StreamCredentialProvider: provider,
	})
	if err != nil {
		return err
	}
	if err := protectBrokerControlOrigins(parent, broker, a.brokerControlURLs(), net.DefaultResolver); err != nil {
		broker.Close()
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	a.egressBroker = &egressBrokerRuntime{
		broker:      broker,
		listeners:   make(map[string]*egressBrokerBinding),
		sessions:    make(map[string]*sandboxBrokerSession),
		ctx:         ctx,
		cancel:      cancel,
		listen:      defaultEgressBrokerListen,
		newCATimer:  newBrokerCATimer,
		caPushSlots: make(chan struct{}, 8),
	}
	return nil
}

func (a *Agent) stopEgressBroker() {
	b := a.egressBroker
	if b == nil {
		return
	}
	b.closeOnce.Do(func() {
		b.cancel()
		b.mu.Lock()
		b.closed = true
		active := make([]*egressBrokerBinding, 0, len(b.listeners))
		for birth, entry := range b.listeners {
			active = append(active, entry)
			delete(b.listeners, birth)
		}
		sessions := make([]*sandboxBrokerSession, 0, len(b.sessions))
		for sid, sess := range b.sessions {
			sessions = append(sessions, sess)
			delete(b.sessions, sid)
		}
		b.mu.Unlock()
		for _, entry := range active {
			_ = entry.listener.Close()
		}
		b.wg.Wait()
		for _, sess := range sessions {
			sess.close()
		}
		if b.broker != nil {
			b.broker.Close()
		}
	})
}

func (a *Agent) hasBrokerRoutes(routes []string) bool {
	if len(routes) == 0 {
		return true
	}
	b := a.egressBroker
	return b != nil && b.broker != nil && b.broker.HasAllRoutes(routes)
}

// Select the immutable authority and RAM-only placeholder projection together.
// A checkpoint import can supply its already selected generation to the nested
// restore; neither the import nor an async handoff re-resolves names.
func (a *Agent) admitBrokerRoutes(c egress.Captured, admission *egressbroker.RouteAdmission) (egress.Captured, *egressbroker.RouteAdmission, error) {
	if !c.HasCredentialRoutes() {
		return c, nil, nil
	}
	if admission == nil {
		b := a.egressBroker
		if b == nil || b.broker == nil {
			return egress.Captured{}, nil, egress.ErrNotPermitted
		}
		selected, err := b.broker.AdmitRoutes(c.CredentialRoutes)
		if err != nil {
			return egress.Captured{}, nil, err
		}
		admission = &selected
	}
	bound, err := egress.WithCredentialRouteGrants(c, admission.Grants)
	return bound, admission, err
}

type brokerSessionProjection struct {
	staticEnvVars map[string]string
	dynamicRoutes []egressbroker.DynamicRoute
	envCount      int
}

// mergeBrokerSessionProjection validates the guest environment and combined
// authority. Callers doing preflight checks need not allocate the guest env map.
// Dynamic routes have already been normalized and validated.
func mergeBrokerSessionProjection(grants []egress.CredentialRouteGrant, staticPlaceholders, staticEnvVars map[string]string, dynamicRoutes []egressbroker.DynamicRoute) (brokerSessionProjection, error) {
	const maxBrokerEnvVars = 64 // envd /broker/ca rejects any larger map.
	for name := range staticEnvVars {
		if !egressbroker.ValidBrokerEnvVar(name) {
			return brokerSessionProjection{}, errors.New("invalid broker environment variable")
		}
	}
	envCount := len(staticEnvVars)
	for _, route := range dynamicRoutes {
		if len(route.Substitutions) == 0 {
			continue
		}
		for _, grant := range grants {
			host, portText, explicit := strings.Cut(strings.TrimPrefix(grant.Origin, "https://"), ":")
			if host != route.Host {
				continue
			}
			port := 443
			if explicit {
				port, _ = strconv.Atoi(portText) // Captured grant origins are canonical.
			}
			if int(route.Port) == port {
				return brokerSessionProjection{}, errors.New("dynamic substitutions conflict with a granted credential route origin")
			}
		}
		for _, sub := range route.Substitutions {
			if len(staticPlaceholders) != 0 {
				placeholder := strings.ToLower(sub.Placeholder)
				for _, static := range staticPlaceholders {
					lower := strings.ToLower(static)
					if strings.Contains(placeholder, lower) || strings.Contains(lower, placeholder) {
						return brokerSessionProjection{}, errors.New("overlapping static and dynamic credential placeholders")
					}
				}
			}
			if sub.EnvVar != "" {
				if !egressbroker.ValidBrokerEnvVar(sub.EnvVar) {
					return brokerSessionProjection{}, errors.New("invalid broker environment variable")
				}
				if _, exists := staticEnvVars[sub.EnvVar]; exists {
					return brokerSessionProjection{}, errors.New("conflicting static and dynamic broker environment variables")
				}
				envCount++
			}
		}
	}
	if envCount > maxBrokerEnvVars {
		return brokerSessionProjection{}, errors.New("broker environment has too many variables")
	}
	return brokerSessionProjection{staticEnvVars: staticEnvVars, dynamicRoutes: dynamicRoutes, envCount: envCount}, nil
}

func (p brokerSessionProjection) environment() map[string]string {
	if p.envCount == len(p.staticEnvVars) {
		return p.staticEnvVars
	}
	envVars := make(map[string]string, p.envCount)
	maps.Copy(envVars, p.staticEnvVars)
	for _, route := range p.dynamicRoutes {
		for _, sub := range route.Substitutions {
			if sub.EnvVar != "" {
				envVars[sub.EnvVar] = sub.Placeholder
			}
		}
	}
	return envVars
}

func admissionBrokerSessionProjection(grants []egress.CredentialRouteGrant, admission *egressbroker.RouteAdmission, dynamicRoutes []egressbroker.DynamicRoute) (brokerSessionProjection, error) {
	if admission == nil {
		return mergeBrokerSessionProjection(grants, nil, nil, dynamicRoutes)
	}
	return mergeBrokerSessionProjection(grants, admission.Placeholders, admission.EnvVars, dynamicRoutes)
}

func (a *Agent) brokerRouteNames() []string {
	b := a.egressBroker
	if b == nil || b.broker == nil {
		return nil
	}
	return b.broker.RouteNames()
}

func (a *Agent) brokerSyntheticHosts(routes []string) map[string]netip.Addr {
	b := a.egressBroker
	if b == nil || b.broker == nil || len(routes) == 0 {
		return nil
	}
	hosts, err := b.broker.SyntheticHostsForRoutes(routes, netip.MustParseAddr(firecracker.GuestHostAlias))
	if err != nil {
		return nil
	}
	return hosts
}

func (a *Agent) brokerSyntheticHostsFor(routes, brokerHosts []string) map[string]netip.Addr {
	gw := netip.MustParseAddr(firecracker.GuestHostAlias)
	var out map[string]netip.Addr
	if len(routes) > 0 {
		out = a.brokerSyntheticHosts(routes)
	}
	if len(brokerHosts) == 0 {
		return out
	}
	if out == nil {
		out = make(map[string]netip.Addr, len(brokerHosts))
	}
	for _, h := range brokerHosts {
		out[h] = gw
	}
	return out
}

func (a *Agent) restoreSealedDynamicRoutes(sandboxID string, captured egress.Captured, sealed []byte) error {
	if len(sealed) == 0 {
		return nil
	}
	b := a.egressBroker
	if b == nil || b.broker == nil || !b.broker.HasEnvelopeKey() {
		return errors.New("dynamic rules key unavailable")
	}
	dyn, err := b.broker.OpenDynamicRoutes(sandboxID, sealed)
	if err != nil {
		return err
	}
	defer egressbroker.ClearDynamicRoutes(dyn)
	_, err = a.ensureSandboxBrokerSessionState(sandboxID, captured.CredentialRoutes, captured.CredentialRouteGrants, dyn, false, true)
	return err
}

func (a *Agent) ensureSandboxBrokerSessionState(sandboxID string, routes []string, grants []egress.CredentialRouteGrant, dynamicRoutes []egressbroker.DynamicRoute, preserveDynamic bool, allowEmptyCA bool) (*sandboxBrokerSession, error) {
	b := a.egressBroker
	if b == nil || b.broker == nil {
		return nil, errors.New("egress broker runtime unavailable")
	}
	var validatedDyn []egressbroker.DynamicRoute
	if !preserveDynamic {
		var err error
		validatedDyn, err = egressbroker.ValidateDynamicRoutes(dynamicRoutes)
		if err != nil {
			return nil, err
		}
		defer func() { egressbroker.ClearDynamicRoutes(validatedDyn) }()
		if len(routes) == 0 && len(validatedDyn) == 0 && !allowEmptyCA {
			a.retireSandboxBrokerSession(sandboxID)
			return nil, nil
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || a.selfFenced.Load() {
		return nil, ErrClosed
	}
	prev := b.sessions[sandboxID]
	if prev != nil && prev.ca != nil && slices.Equal(prev.routes, routes) && slices.Equal(prev.grants, grants) {
		if !preserveDynamic {
			projection, err := mergeBrokerSessionProjection(prev.grants, prev.placeholders, prev.staticEnvVars, validatedDyn)
			if err != nil {
				return nil, err
			}
			egressbroker.ClearDynamicRoutes(prev.dynamicRoutes)
			prev.dynamicRoutes, prev.envVars = validatedDyn, projection.environment()
			validatedDyn = nil
		}
		return prev, nil
	}
	if preserveDynamic && len(routes) == 0 && !allowEmptyCA {
		return nil, nil
	}
	var placeholders, staticEnvVars map[string]string
	if len(routes) > 0 {
		var err error
		if allowEmptyCA {
			placeholders, staticEnvVars, err = b.broker.GenerateAvailableSandboxPlaceholders(routes)
		} else {
			placeholders, staticEnvVars, err = b.broker.GenerateSandboxPlaceholders(routes)
		}
		if err != nil {
			return nil, err
		}
	}
	projection, err := mergeBrokerSessionProjection(grants, placeholders, staticEnvVars, validatedDyn)
	if err != nil {
		return nil, err
	}
	ca, err := egressbroker.GenerateEphemeralCAWithClock(sandboxID, a.wallTime)
	if err != nil {
		return nil, err
	}
	sCtx, sCancel := context.WithCancel(b.ctx)
	sess := &sandboxBrokerSession{
		sandboxID:     sandboxID,
		routes:        slices.Clone(routes),
		grants:        slices.Clone(grants),
		dynamicRoutes: validatedDyn,
		ca:            ca,
		placeholders:  placeholders,
		staticEnvVars: staticEnvVars,
		envVars:       projection.environment(),
		streamCtx:     sCtx,
		streamCancel:  sCancel,
	}
	validatedDyn = nil
	if a.selfFenced.Load() {
		sess.close()
		return nil, ErrClosed
	}
	b.sessions[sandboxID] = sess
	if prev != nil {
		a.bindBrokerCARenewalLocked(b, sess, prev.caBinding, true)
		prev.close()
	}
	return sess, nil
}

// stageSandboxBrokerSession prepares a replacement broker session without
// mutating or closing the currently active session, so a failed UpdateNetwork
// preserves existing static CAs and cg_ph_ placeholders untouched.
func (a *Agent) stageSandboxBrokerSession(sandboxID string, captured egress.Captured, admission *egressbroker.RouteAdmission, dynamicRoutes []egressbroker.DynamicRoute) (*sandboxBrokerSession, error) {
	b := a.egressBroker
	if b == nil || b.broker == nil {
		return nil, errors.New("egress broker runtime unavailable")
	}
	routes, grants := captured.CredentialRoutes, captured.CredentialRouteGrants
	projection, err := admissionBrokerSessionProjection(grants, admission, dynamicRoutes)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || a.selfFenced.Load() {
		return nil, ErrClosed
	}
	// Only a previously installed CA may be shared. Even when names have
	// not changed, placeholders and env keys come from this admission.
	var ca *egressbroker.EphemeralCA
	if existing := b.sessions[sandboxID]; existing != nil && slices.Equal(existing.routes, routes) {
		ca = existing.ca
	}
	if ca == nil {
		var err error
		ca, err = egressbroker.GenerateEphemeralCAWithClock(sandboxID, a.wallTime)
		if err != nil {
			return nil, err
		}
	}
	sCtx, sCancel := context.WithCancel(b.ctx)
	sess := &sandboxBrokerSession{
		sandboxID: sandboxID, routes: slices.Clone(routes), grants: slices.Clone(grants), ca: ca,
		dynamicRoutes: egressbroker.CloneDynamicRoutes(dynamicRoutes),
		envVars:       projection.environment(),
		streamCtx:     sCtx, streamCancel: sCancel,
	}
	if admission != nil {
		sess.placeholders, sess.staticEnvVars = admission.Placeholders, admission.EnvVars
	}
	return sess, nil
}

// commitSandboxBrokerSession installs staged as the active session, cancelling
// the previous session's streams immediately and closing the old CA only if it
// was replaced.
func (a *Agent) commitSandboxBrokerSession(sandboxID string, staged *sandboxBrokerSession) {
	b := a.egressBroker
	if b == nil || sandboxID == "" {
		if staged != nil {
			staged.close()
		}
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		if staged != nil {
			staged.close()
		}
		return
	}
	prev := b.sessions[sandboxID]
	if staged == nil {
		delete(b.sessions, sandboxID)
	} else {
		b.sessions[sandboxID] = staged
		if prev != nil {
			// UpdateNetwork has already acknowledged the staged CA.
			a.bindBrokerCARenewalLocked(b, staged, prev.caBinding, false)
		}
	}
	if prev != nil {
		prev.closeWithCA(staged == nil || prev.ca != staged.ca)
		b.broker.RetireSandbox(sandboxID)
	}
}

// abortSandboxBrokerSession discards an uncommitted staged session without
// disturbing the currently active session's CA or placeholders.
func (a *Agent) abortSandboxBrokerSession(sandboxID string, staged *sandboxBrokerSession) {
	if staged == nil {
		return
	}
	b := a.egressBroker
	closeCA := true
	if b != nil && sandboxID != "" {
		b.mu.Lock()
		if cur := b.sessions[sandboxID]; cur != nil && cur.ca == staged.ca {
			closeCA = false
		}
		b.mu.Unlock()
	}
	staged.closeWithCA(closeCA)
}

func (a *Agent) activeDynamicBrokerHosts(sandboxID string) []string {
	b := a.egressBroker
	if b == nil || sandboxID == "" {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	sess := b.sessions[sandboxID]
	if sess == nil || len(sess.dynamicRoutes) == 0 {
		return nil
	}
	return egressbroker.DynamicRouteHosts(sess.dynamicRoutes)
}

func (a *Agent) sandboxBrokerSessionFor(sandboxID string) (*egressbroker.EphemeralCA, map[string]string, []egressbroker.DynamicRoute) {
	ca, ph, dyn, _ := a.sandboxBrokerSessionWithCtx(sandboxID)
	return ca, ph, dyn
}

func (a *Agent) sandboxBrokerSessionWithCtx(sandboxID string) (*egressbroker.EphemeralCA, map[string]string, []egressbroker.DynamicRoute, context.Context) {
	b := a.egressBroker
	if b == nil || sandboxID == "" {
		return nil, nil, nil, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	sess := b.sessions[sandboxID]
	if sess == nil || sess.ca == nil {
		return nil, nil, nil, nil
	}
	var phCopy map[string]string
	if len(sess.placeholders) > 0 {
		phCopy = make(map[string]string, len(sess.placeholders))
		for k, v := range sess.placeholders {
			phCopy[k] = v
		}
	}
	return sess.ca, phCopy, egressbroker.CloneDynamicRoutes(sess.dynamicRoutes), sess.streamCtx
}

// Resident pause keeps the broker session for resume, but its upstream
// connections must not outlive the current data grant.
func (a *Agent) retireEgressBrokerPool(id string) {
	if b := a.egressBroker; b != nil && b.broker != nil {
		b.broker.RetireSandbox(id)
	}
}

func (a *Agent) retireSandboxBrokerSession(sandboxID string) {
	b := a.egressBroker
	if b == nil || sandboxID == "" {
		return
	}
	b.mu.Lock()
	sess := b.sessions[sandboxID]
	delete(b.sessions, sandboxID)
	if sess != nil {
		sess.close()
	}
	b.mu.Unlock()
	b.broker.RetireSandbox(sandboxID)
}

// BrokerPortsFor implements worker.BrokerProvider.
func (a *Agent) BrokerPortsFor(routes []string) ([]uint16, error) {
	b := a.egressBroker
	if b == nil || b.broker == nil {
		if len(routes) == 0 {
			return nil, nil
		}
		return nil, errors.New("egress broker runtime unavailable")
	}
	return b.broker.PortsForRoutes(routes)
}

// BrokerInitFor implements worker.BrokerProvider for fresh sandbox creation.
func (a *Agent) BrokerInitFor(sandboxID string, routes []string) (worker.BrokerInitData, error) {
	return a.brokerInit(sandboxID, routes, false)
}

// BrokerRestoreFor implements worker.BrokerProvider for restored sandboxes.
func (a *Agent) BrokerRestoreFor(sandboxID string, routes []string) (worker.BrokerInitData, error) {
	return a.brokerInit(sandboxID, routes, true)
}

func (a *Agent) brokerInit(sandboxID string, routes []string, restore bool) (worker.BrokerInitData, error) {
	var grants []egress.CredentialRouteGrant
	if len(routes) != 0 {
		// The worker passes only route names; the journal owns their immutable
		// admission and remains authoritative even if those names were rebound.
		i, _, err := a.journal.cachedInstance(context.Background(), sandboxID)
		if err != nil {
			return worker.BrokerInitData{}, err
		}
		grants = i.Egress.CredentialRouteGrants
	}
	sess, err := a.ensureSandboxBrokerSessionState(sandboxID, routes, grants, nil, true, restore)
	if err != nil || sess == nil {
		return worker.BrokerInitData{}, err
	}
	b := a.egressBroker
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sessions[sandboxID] != sess || a.selfFenced.Load() {
		return worker.BrokerInitData{}, ErrClosed
	}
	return worker.BrokerInitData{CAPEM: sess.ca.CertPEMString(), EnvVars: maps.Clone(sess.envVars)}, nil
}

// authorizeEgressBroker checks live journal identity, execution generation,
// applied slot receipt, integrity fence, active non-suspended phase,
// non-expired lease, captured allowed routes, and in-RAM ephemeral CA. When
// registerStream is true, it also registers the HTTP request under A1
// data-stream custody in the same critical section so expiry, deletion,
// suspension, fencing, or shutdown immediately aborts active broker streams.
// unboundAudit supplies the listener's identity when no live receipt can be
// authorized; its grant is used only for denial.
func (a *Agent) authorizeEgressBroker(reqCtx context.Context, slot int, birth string, registerStream bool, unboundAudit func() egressbroker.AuthGrant) (egressbroker.AuthGrant, error) {
	if slot < 1 || slot > 32767 || birth == "" {
		return egressbroker.AuthGrant{}, egressbroker.ErrUnauthorized
	}
	denyUnbound := func() (egressbroker.AuthGrant, error) {
		if unboundAudit != nil {
			return unboundAudit(), egressbroker.ErrUnauthorized
		}
		return egressbroker.AuthGrant{}, egressbroker.ErrUnauthorized
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || a.selfFenced.Load() {
		return denyUnbound()
	}
	binding, ok := a.journal.cachedEgressSlot(reqCtx, slot)
	if !ok || binding.Receipt.Birth != birth {
		return denyUnbound()
	}
	grant := egressbroker.AuthGrant{
		AuditIdentity: brokerAuditIdentity(slot, binding.Receipt),
		SandboxID:     binding.SandboxID,
		Owner:         binding.Owner,
	}
	instance, phase, err := a.journal.cachedInstance(reqCtx, binding.SandboxID)
	if err != nil {
		return grant, egressbroker.ErrUnauthorized
	}
	if instance.ID != binding.SandboxID || instance.Owner != binding.Owner || instance.Owner.Generation == 0 ||
		instance.Owner != a.owner(instance.Owner.Generation) ||
		instance.Egress.Digest != binding.Receipt.PolicyDigest ||
		!instance.Egress.HasBroker() {
		return grant, egressbroker.ErrUnauthorized
	}
	grant.PolicyDigest = instance.Egress.Digest
	grant.ExpiresAt = instance.ExpiresAt
	if a.custodyUnknown[instance.ID] || a.egressIntegrityFencedLocked(instance.ID) {
		return grant, egressbroker.ErrUnauthorized
	}
	if instance.ExpiresAt.IsZero() || a.instanceExpired(instance) {
		return grant, egressbroker.ErrLeaseExpired
	}
	if phase != "ready" || a.active[instance.ID] {
		return grant, egressbroker.ErrUnauthorized
	}
	ca, placeholders, dynamicRoutes, sessStreamCtx := a.sandboxBrokerSessionWithCtx(instance.ID)
	if ca == nil {
		return grant, egressbroker.ErrUnauthorized
	}
	if registerStream {
		streamCtx, finish, err := a.registerDataStreamLocked(reqCtx, instance)
		if err != nil {
			egressbroker.ClearDynamicRoutes(dynamicRoutes)
			if errors.Is(err, errDataStreamExpired) {
				return grant, egressbroker.ErrLeaseExpired
			}
			return grant, egressbroker.ErrUnauthorized
		}
		if sessStreamCtx != nil {
			combinedCtx, cancelCombined := context.WithCancel(streamCtx)
			stopSess := context.AfterFunc(sessStreamCtx, cancelCombined)
			origFinish := finish
			finish = func() {
				stopSess()
				cancelCombined()
				if origFinish != nil {
					origFinish()
				}
			}
			streamCtx = combinedCtx
		}
		grant.StreamCtx = streamCtx
		grant.Finish = finish
	}
	grant.AllowedRoutes = slices.Clone(instance.Egress.CredentialRoutes)
	if grants := instance.Egress.CredentialRouteGrants; len(grants) != 0 {
		grant.RouteGrants = make(map[string]egress.CredentialRouteGrant, len(grants))
		for _, g := range grants {
			grant.RouteGrants[g.Name] = g
		}
	}
	grant.Placeholders = placeholders
	grant.DynamicRoutes = dynamicRoutes
	grant.AllowedDomains = slices.Clone(instance.Egress.Domains)
	grant.DomainDeny = slices.Clone(instance.Egress.DomainDeny)
	grant.DeniedPrefixes = slices.Clone(instance.Egress.Request.DenyOut)
	grant.EffectiveRules = slices.Clone(instance.Egress.Effective)
	grant.CA = ca
	return grant, nil
}

// attachEgressBroker binds one unprivileged per-slot transparent TLS credential
// broker listener before guest execution for broker-enabled captures. Non-broker
// captures attach no listener and incur zero extra sockets or goroutines.
func (a *Agent) attachEgressBroker(ctx context.Context, id string, slot int, receipt firecracker.NetworkReceipt) error {
	b := a.egressBroker
	if b == nil {
		return errors.New("egress broker runtime unavailable")
	}
	if slot < 1 || slot > 32767 || receipt.Validate() != nil {
		return errors.Join(firecracker.ErrNetworkIntegrity, errors.New("invalid egress broker receipt"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	closed := a.closed || a.selfFenced.Load()
	instance, phase, readErr := a.journal.cachedInstance(ctx, id)
	fenced := a.egressIntegrityFencedLocked(id)
	a.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if closed {
		return ErrClosed
	}
	if readErr != nil || bindingTerminal(phase) || instance.Egress.Digest != receipt.PolicyDigest {
		return errors.Join(firecracker.ErrNetworkIntegrity, errors.New("egress broker binding mismatch"))
	}
	if !instance.Egress.HasBroker() {
		return nil
	}
	if fenced {
		return errors.Join(firecracker.ErrNetworkIntegrity, errors.New("egress broker integrity fenced"))
	}
	if b.broker == nil {
		return errors.Join(firecracker.ErrNetworkIntegrity, errors.New("egress broker runtime unavailable"))
	}

	// A retired route must not fence an already installed slot during daemon
	// recovery. Its listener remains fail-closed for the retired name while
	// preserving the CA, placeholders and DNS of routes that still exist.
	if _, err := a.ensureSandboxBrokerSessionState(id, instance.Egress.CredentialRoutes, instance.Egress.CredentialRouteGrants, nil, true, true); err != nil {
		return err
	}

	b.mu.Lock()
	if b.closed || a.selfFenced.Load() {
		b.mu.Unlock()
		return ErrClosed
	}
	if existing, ok := b.listeners[receipt.Birth]; ok && existing.id == id && existing.slot == slot {
		b.updateBrokerCAReceiptLocked(existing, receipt)
		a.bindBrokerCARenewalLocked(b, b.sessions[id], existing, phase == "ready" || phase == "paused")
		b.mu.Unlock()
		return nil
	}
	var stale []*egressBrokerBinding
	for otherBirth, other := range b.listeners {
		if other.slot == slot && otherBirth != receipt.Birth {
			stale = append(stale, other)
			delete(b.listeners, otherBirth)
			b.unbindBrokerCARenewalLocked(other)
		}
	}
	listenFn := b.listen
	maxInFlight := b.broker.MaxInFlightPerSlot()
	// Shutdown must join publishers that have not installed their listener yet
	// and closures of stale listeners already removed from the map.
	b.wg.Add(1)
	b.mu.Unlock()
	defer b.wg.Done()

	for _, prev := range stale {
		_ = prev.listener.Close()
		b.broker.RetireSandbox(prev.id)
	}

	birth := receipt.Birth
	entry := &egressBrokerBinding{id: id, slot: slot, receipt: receipt}
	owner := instance.Owner
	unboundAudit := func() egressbroker.AuthGrant {
		// Even if authority has been revoked or this listener has not
		// yet been published, attribute denial to the actual listener.
		b.mu.Lock()
		identity := brokerAuditIdentity(slot, entry.receipt)
		b.mu.Unlock()
		return egressbroker.AuthGrant{AuditIdentity: identity, SandboxID: id, Owner: owner}
	}
	tlsCfg := b.broker.TLSConfigForSlot(func(hsCtx context.Context) (egressbroker.AuthGrant, error) {
		return a.authorizeEgressBroker(hsCtx, slot, birth, false, unboundAudit)
	})
	handler := b.broker.HandlerForSlot(func(reqCtx context.Context) (egressbroker.AuthGrant, error) {
		return a.authorizeEgressBroker(reqCtx, slot, birth, true, unboundAudit)
	})
	ln, err := listenFn(slot, maxInFlight, tlsCfg, handler)
	if err != nil {
		return err
	}

	a.mu.Lock()
	b.mu.Lock()
	if b.closed || a.closed || a.selfFenced.Load() {
		b.mu.Unlock()
		a.mu.Unlock()
		_ = ln.Close()
		return ErrClosed
	}
	if existing, ok := b.listeners[birth]; ok {
		same := existing.id == id && existing.slot == slot
		if same && existing.receipt.Generation < receipt.Generation {
			b.updateBrokerCAReceiptLocked(existing, receipt)
		}
		b.mu.Unlock()
		a.mu.Unlock()
		_ = ln.Close()
		if same {
			return nil
		}
		return errors.Join(firecracker.ErrNetworkIntegrity, errors.New("duplicate egress broker birth"))
	}
	entry.listener = ln
	b.listeners[birth] = entry
	a.bindBrokerCARenewalLocked(b, b.sessions[id], entry, phase == "ready" || phase == "paused")
	b.mu.Unlock()
	a.mu.Unlock()
	return nil
}

func (a *Agent) dropEgressBrokerConnections(slot int, receipt firecracker.NetworkReceipt) bool {
	b := a.egressBroker
	if b == nil || receipt.Birth == "" {
		return false
	}
	b.mu.Lock()
	entry := b.listeners[receipt.Birth]
	if entry != nil && (slot == 0 || entry.slot == slot) {
		b.updateBrokerCAReceiptLocked(entry, receipt)
		ln := entry.listener
		b.mu.Unlock()
		ln.DropConnections()
		b.broker.RetireSandbox(entry.id)
		return true
	}
	b.mu.Unlock()
	return false
}

func (a *Agent) detachEgressBroker(slot int, birth string) {
	b := a.egressBroker
	if b == nil || birth == "" {
		return
	}
	b.mu.Lock()
	entry := b.listeners[birth]
	var retiredSession *sandboxBrokerSession
	var pendingCA *brokerCAAttempt
	if entry != nil && (slot == 0 || entry.slot == slot) {
		b.wg.Add(1)
		defer b.wg.Done()
		delete(b.listeners, birth)
		pendingCA = entry.caAttempt
		b.unbindBrokerCARenewalLocked(entry)
		stillBound := false
		for _, other := range b.listeners {
			if other.id == entry.id {
				stillBound = true
				break
			}
		}
		if !stillBound {
			retiredSession = b.sessions[entry.id]
			delete(b.sessions, entry.id)
			if retiredSession != nil {
				retiredSession.streamCancel()
			}
		}
	} else {
		entry = nil
	}
	b.mu.Unlock()
	// The worker invokes detach before tearing down/recycling the slot. Do
	// not let a canceled refresh dial the old slot after it is reusable.
	if pendingCA != nil {
		<-pendingCA.done
	}
	if entry != nil {
		b.broker.RetireSandbox(entry.id)
		_ = entry.listener.Close()
	}
	if retiredSession != nil {
		retiredSession.close()
	}
}

// retireEgressBrokerBindingLocked removes any per-slot broker listeners and
// wipes the in-RAM ephemeral CA session for id while the caller holds a.mu,
// closing listeners asynchronously on b.wg so Close() never deadlocks against
// in-flight handlers reading the journal under a.mu.
func (a *Agent) retireEgressBrokerBindingLocked(id string) {
	b := a.egressBroker
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	var removed []*egressBrokerBinding
	for birth, entry := range b.listeners {
		if entry.id == id {
			removed = append(removed, entry)
			delete(b.listeners, birth)
			b.unbindBrokerCARenewalLocked(entry)
		}
	}
	retiredSession := b.sessions[id]
	delete(b.sessions, id)
	if retiredSession != nil {
		retiredSession.streamCancel()
	}
	if len(removed) > 0 || retiredSession != nil {
		b.wg.Add(1)
	}
	b.mu.Unlock()
	b.broker.RetireSandbox(id)
	if len(removed) > 0 || retiredSession != nil {
		go func() {
			defer b.wg.Done()
			for _, entry := range removed {
				_ = entry.listener.Close()
			}
			if retiredSession != nil {
				retiredSession.close()
			}
		}()
	}
}
