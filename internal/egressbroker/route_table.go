package egressbroker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/cwj2001/cellglen/internal/egress"
)

// RouteAdmission owns a sandbox's immutable grants, required ports and guest
// placeholder projections, all selected from the same route-table generation.
type RouteAdmission struct {
	Grants       []egress.CredentialRouteGrant
	Ports        []uint16
	Placeholders map[string]string
	EnvVars      map[string]string
}

// AdmitRoutes selects named routes for a new or explicitly reauthorized sandbox.
func (b *Broker) AdmitRoutes(names []string) (RouteAdmission, error) {
	names, err := egress.NormalizeCredentialRoutes(names)
	if err != nil || len(names) == 0 {
		return RouteAdmission{}, err
	}
	routes := b.table.Load().routes
	out := RouteAdmission{
		Grants: make([]egress.CredentialRouteGrant, 0, len(names)),
		Ports:  make([]uint16, 0, len(names)),
	}
	for _, name := range names {
		r := routes[name]
		if r == nil {
			return RouteAdmission{}, errors.New("unknown credential route")
		}
		out.Grants = append(out.Grants, r.credentialGrant())
		out.Ports = append(out.Ports, r.origin.portNum)
		if err := out.addPlaceholder(r); err != nil {
			return RouteAdmission{}, err
		}
	}
	out.Ports, err = normalizeRoutePorts(out.Ports)
	if err != nil {
		return RouteAdmission{}, err
	}
	return out, nil
}

func (a *RouteAdmission) addPlaceholder(r *compiledRoute) error {
	ph := r.requirePlaceholder
	if ph == "" && r.envVar != "" {
		var err error
		ph, err = GeneratePlaceholder()
		if err != nil {
			return err
		}
	}
	if ph != "" {
		if a.Placeholders == nil {
			a.Placeholders = make(map[string]string)
		}
		a.Placeholders[r.name] = ph
	}
	if r.envVar != "" {
		if _, exists := a.EnvVars[r.envVar]; exists {
			return errors.New("conflicting envVar across granted credential routes")
		}
		if a.EnvVars == nil {
			a.EnvVars = make(map[string]string)
		}
		a.EnvVars[r.envVar] = ph
	}
	return nil
}

type routeTable struct {
	routes           map[string]*compiledRoute
	routesByHostPort map[hostPortKey][]*compiledRoute
	routesByHost     map[string][]*compiledRoute
	routeList        []string
}

func newRouteTable(size int) *routeTable {
	if size == 0 {
		return &routeTable{}
	}
	return &routeTable{
		routes:           make(map[string]*compiledRoute, size),
		routesByHostPort: make(map[hostPortKey][]*compiledRoute, size),
		routesByHost:     make(map[string][]*compiledRoute, size),
		routeList:        make([]string, 0, size),
	}
}

func (table *routeTable) add(r *compiledRoute) {
	table.routes[r.name] = r
	key := hostPortKey{host: r.origin.host, port: r.origin.portNum}
	table.routesByHostPort[key] = append(table.routesByHostPort[key], r)
	table.routesByHost[r.origin.host] = append(table.routesByHost[r.origin.host], r)
	table.routeList = append(table.routeList, r.name)
}

func (b *Broker) compileRouteTable(routes []CredentialRouteConfig, fromStream bool) (*routeTable, error) {
	table := newRouteTable(len(routes))
	for _, r := range routes {
		origin, err := parseHTTPSOrigin(r.Origin)
		if err != nil {
			return nil, err
		}
		compiled, err := b.compileRoute(r, origin)
		if err != nil {
			return nil, err
		}
		compiled.fromStream = fromStream
		table.add(compiled)
	}
	return table, nil // Normalization already sorted routes by name.
}

func mergeRouteTables(local, stream *routeTable) (*routeTable, error) {
	if len(local.routes) == 0 {
		return stream, nil
	}
	if len(stream.routes) == 0 {
		return local, nil
	}
	size := len(local.routes) + len(stream.routes)
	if size > egress.MaxCredentialRoutes {
		return nil, errors.New("too many credential broker routes after merging static and dynamic routes")
	}
	table := newRouteTable(size)
	maps.Copy(table.routes, local.routes)
	for key, routes := range local.routesByHostPort {
		table.routesByHostPort[key] = slices.Clip(routes)
	}
	for host, routes := range local.routesByHost {
		table.routesByHost[host] = slices.Clip(routes)
	}
	table.routeList = append(table.routeList, local.routeList...)
	var placeholders map[string]struct{}
	for _, r := range local.routes {
		if r.requirePlaceholder != "" {
			if placeholders == nil {
				placeholders = make(map[string]struct{})
			}
			placeholders[r.requirePlaceholder] = struct{}{}
		}
	}
	for _, r := range stream.routes {
		peers := local.routesByHostPort[hostPortKey{host: r.origin.host, port: r.origin.portNum}]
		if local.routes[r.name] != nil || len(peers) > 0 && (!peers[0].hasPlaceholder() || !r.hasPlaceholder()) {
			return nil, errors.New("dynamic credential route shadows a static route name or origin")
		}
		if _, duplicate := placeholders[r.requirePlaceholder]; duplicate {
			return nil, errors.New("dynamic credential route duplicates a static route placeholder")
		}
		table.add(r)
	}
	slices.Sort(table.routeList)
	return table, nil
}

func (b *Broker) compileRoute(r CredentialRouteConfig, origin parsedOrigin) (*compiledRoute, error) {
	var roots *x509.CertPool
	var err error
	switch {
	case r.CAPEM != "":
		roots, err = loadCABundlePEM(r.CAPEM)
	case r.CAFile != "":
		roots, err = loadCABundle(r.CAFile)
	}
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(b.cfg.UpstreamTimeoutSeconds) * time.Second
	tr := &http.Transport{
		DialContext: newRouteDialer(origin.host, origin.port, b.hardDeny, b.topologyProtected,
			r.AllowPrivateUpstream, r.AllowedPrivateCIDRs, b.resolver, min(10*time.Second, timeout), b.dialDeps),
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: origin.host,
			RootCAs:    roots,
		},
	}
	var h1Client *http.Client
	if r.AllowWebSockets {
		h1Client = upgradeClient(tr)
	}
	return &compiledRoute{
		name: r.Name, origin: origin, headerName: r.HeaderName, headerPrefix: r.HeaderPrefix,
		allowWebSockets: r.AllowWebSockets, h1Client: h1Client,
		secretFile: r.SecretFile, secretless: r.Secretless, secretRef: r.SecretRef,
		envVar: r.EnvVar, requirePlaceholder: r.RequirePlaceholder,
		allowedMethods: r.AllowedMethods, allowedPathPrefixes: r.AllowedPathPrefixes,
		transport: tr, client: &http.Client{Transport: tr, CheckRedirect: refuseRedirect},
	}, nil
}

func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// PrepareDynamicRoutes validates and compiles a replacement Stream 2 route set
// without mutating live state. Invoke the returned commit after the matching
// LKG bundle is durable. Policy callers serialize prepare/persist/commit by revision.
// If the local routes have since changed and conflict, the commit publishes nothing.
func (b *Broker) PrepareDynamicRoutes(routes []CredentialRouteConfig) (commit func(), err error) {
	publish, err := b.prepareDynamicRouteSwap(routes)
	if err != nil {
		return nil, err
	}
	return func() { _ = publish() }, nil
}

func (b *Broker) prepareDynamicRouteSwap(routes []CredentialRouteConfig) (func() error, error) {
	norm, err := normalizePolicyRoutes(routes, b.provider != nil || b.streamProvider != nil)
	if err != nil {
		return nil, err
	}
	control := b.control.Load()
	for _, r := range norm {
		origin, err := parseHTTPSOrigin(r.Origin)
		if err != nil {
			return nil, err
		}
		if control != nil && slices.Contains(control.hosts, origin.host) {
			return nil, errors.New("dynamic credential route targets a protected controller hostname")
		}
		for _, p := range r.AllowedPrivateCIDRs {
			if overlapsPrefix(p, b.hardDeny) || control != nil && overlapsPrefix(p, control.prefixes) {
				return nil, errors.New("dynamic credential route private exception overlaps protected topology")
			}
		}
	}
	stream, err := b.compileRouteTable(norm, true)
	if err != nil {
		return nil, err
	}
	return b.prepareRouteSwap(stream, true)
}

// PrepareLocalRoutes stages a trusted local JSON refresh without changing any
// published routes. If the Stream 2 routes have changed and conflict by commit
// time, the commit publishes nothing.
func (b *Broker) PrepareLocalRoutes(routes []CredentialRouteConfig) (commit func(), err error) {
	norm, err := normalizeCredentialRoutes(routes, b.provider != nil, false)
	if err != nil {
		return nil, err
	}
	if err := validateRouteFiles(Config{Routes: norm}); err != nil {
		return nil, err
	}
	local, err := b.compileRouteTable(norm, false)
	if err != nil {
		return nil, err
	}
	publish, err := b.prepareRouteSwap(local, false)
	if err != nil {
		return nil, err
	}
	return func() { _ = publish() }, nil
}

func (b *Broker) prepareRouteSwap(replacement *routeTable, fromStream bool) (func() error, error) {
	// Stage one half against an immutable snapshot of the other half.
	routePair := func() (local, stream *routeTable) {
		if fromStream {
			return b.staticTable, replacement
		}
		return replacement, b.streamTable
	}
	b.routeMu.Lock()
	local, stream := routePair()
	b.routeMu.Unlock()
	next, err := mergeRouteTables(local, stream)
	if err != nil {
		return nil, err
	}
	return sync.OnceValue(func() error {
		b.routeMu.Lock()
		defer b.routeMu.Unlock()
		if b.closed.Load() {
			return nil
		}
		currentLocal, currentStream := routePair()
		if currentLocal != local || currentStream != stream {
			var err error
			next, err = mergeRouteTables(currentLocal, currentStream)
			if err != nil {
				return err
			}
		}
		b.staticTable, b.streamTable = currentLocal, currentStream
		previous := b.table.Swap(next)
		b.retiredTransports = slices.DeleteFunc(b.retiredTransports, func(ref weak.Pointer[http.Transport]) bool {
			return ref.Value() == nil
		})
		for name, r := range previous.routes {
			if next.routes[name] != r {
				// Requests that already selected the old table may finish a
				// dial after retirement. Track both pools without retaining them.
				r.closeIdle()
				b.retiredTransports = append(b.retiredTransports, weak.Make(r.transport))
				if r.h1Client != nil {
					b.retiredTransports = append(b.retiredTransports, weak.Make(r.h1Client.Transport.(*http.Transport)))
				}
			}
		}
		return nil
	}), nil
}

// ReplaceDynamicRoutes atomically replaces all Stream 2 routes, retaining local routes.
func (b *Broker) ReplaceDynamicRoutes(routes []CredentialRouteConfig) error {
	commit, err := b.prepareDynamicRouteSwap(routes)
	if err != nil {
		return err
	}
	return commit()
}

type controlInventory struct {
	prefixes []netip.Prefix
	hosts    []string
}

type controlDeny struct {
	atomic.Pointer[controlInventory]
}

func (d *controlDeny) blocksIP(ip netip.Addr) bool {
	if inventory := d.Load(); inventory != nil {
		for _, p := range inventory.prefixes {
			if p.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func (d *controlDeny) blocksHost(host string) bool {
	inventory := d.Load()
	return inventory != nil && slices.Contains(inventory.hosts, host)
}

func overlapsPrefix(p netip.Prefix, inventory []netip.Prefix) bool {
	for _, denied := range inventory {
		if p.Overlaps(denied) {
			return true
		}
	}
	return false
}

// ProtectControlAddresses adds immutable controller exclusions learned from Stream 1.
// No route replacement or topology rollback can remove them from this broker.
func (b *Broker) ProtectControlAddresses(prefixes []netip.Prefix) {
	b.protectControl(prefixes, nil)
}

// ProtectControlHosts denies controller origins by name even when their DNS is
// unavailable or between address inventories.
func (b *Broker) ProtectControlHosts(hosts []string) {
	b.protectControl(nil, hosts)
}

func (b *Broker) protectControl(prefixes []netip.Prefix, hosts []string) {
	b.routeMu.Lock()
	defer b.routeMu.Unlock()
	var next controlInventory
	if old := b.control.Load(); old != nil {
		next = *old
		next.prefixes = slices.Clip(next.prefixes)
		next.hosts = slices.Clip(next.hosts)
	}
	before := len(next.prefixes) + len(next.hosts)
	for _, p := range prefixes {
		if p.IsValid() && !p.Addr().Is4In6() && !slices.Contains(next.prefixes, p.Masked()) {
			next.prefixes = append(next.prefixes, p.Masked())
		}
	}
	for _, h := range hosts {
		if host, err := egress.CanonicalDomainName(h); err == nil && !slices.Contains(next.hosts, host) {
			next.hosts = append(next.hosts, host)
		}
	}
	if len(next.prefixes)+len(next.hosts) == before {
		return
	}
	b.control.Store(&next)
	b.closeRouteIdleConnections()
}

func (r *compiledRoute) credentialGrant() egress.CredentialRouteGrant {
	return egress.CredentialRouteGrant{
		Name: r.name, Origin: r.origin.canonical, Secretless: r.secretless, SecretRef: r.secretRef,
	}
}

func (r *compiledRoute) hasPlaceholder() bool {
	return r.requirePlaceholder != "" || r.envVar != ""
}

func (r *compiledRoute) closeIdle() {
	r.transport.CloseIdleConnections()
	if r.h1Client != nil {
		r.h1Client.CloseIdleConnections()
	}
}

// closeRouteIdleConnections flushes active and retired pools. The caller holds routeMu.
func (b *Broker) closeRouteIdleConnections() {
	b.dynamic.retireAll()
	for _, r := range b.table.Load().routes {
		r.closeIdle()
	}
	b.retiredTransports = slices.DeleteFunc(b.retiredTransports, func(ref weak.Pointer[http.Transport]) bool {
		tr := ref.Value()
		if tr == nil {
			return true
		}
		tr.CloseIdleConnections()
		return false
	})
}

// doUpstream guards reused connections as well as new TCP dials. The callback
// cancels the request before the transport sends headers to a newly protected IP.
func (b *Broker) doUpstream(client *http.Client, req *http.Request, buffered []byte) (*http.Response, context.CancelFunc, error) {
	inventory := b.control.Load()
	if inventory != nil && slices.Contains(inventory.hosts, req.URL.Hostname()) {
		clear(buffered)
		return nil, nil, ErrSSRFBlocked
	}
	if buffered != nil {
		req.ContentLength = int64(len(buffered))
		req.TransferEncoding = nil
		req.Header.Del("Content-Length")
		req.GetBody = nil
		req.Body = http.NoBody
		if len(buffered) != 0 {
			body := &substitutionBody{data: buffered}
			req.Body = body
			defer body.release() // Client.Do owns the matching Close, even on error.
		}
	}
	if inventory == nil || len(inventory.prefixes) == 0 {
		resp, err := client.Do(req)
		return resp, nil, err
	}
	ctx, cancel := context.WithCancel(req.Context())
	var blocked atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if addr, ok := info.Conn.RemoteAddr().(*net.TCPAddr); ok && b.control.blocksIP(addr.AddrPort().Addr().Unmap()) {
			blocked.Store(true)
			cancel()
			_ = info.Conn.Close()
		}
	}})
	resp, err := client.Do(req.WithContext(ctx))
	if blocked.Load() {
		if resp != nil {
			_ = resp.Body.Close()
		}
		cancel()
		return nil, nil, ErrSSRFBlocked
	}
	if err != nil {
		cancel()
		return nil, nil, err
	}
	return resp, cancel, nil
}
