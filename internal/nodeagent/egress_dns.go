package nodeagent

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/net/dns/dnsmessage"
)

type slotDNSListener interface {
	UDPAddr() netip.AddrPort
	TCPAddr() netip.AddrPort
	Close() error
}

type egressDNSBinding struct {
	id       string
	slot     int
	birth    string
	helper   string
	listener slotDNSListener
}

type egressDNSAuth struct {
	id               string
	receipt          firecracker.NetworkReceipt
	expiresAt        time.Time
	hasDomains       bool
	ipv6             bool
	domains          []egress.DomainRule
	domainDeny       []string
	credentialRoutes []string
	brokerHosts      []string
	directDNS        []netip.AddrPort
}

type egressDNSCacheKey struct {
	birth        string
	policyDigest string
	generation   uint32
	qname        string
	qtype        dnsmessage.Type
	rd           bool
	tcp          bool
}

type egressDNSCacheEntry struct {
	reply     []byte
	expiresAt time.Time
}

const (
	egressDNSCacheMaxEntries = 512
	egressDNSCacheMaxTTL     = 15 * time.Second
	egressDNSCacheMinLease   = 2 * time.Second
)

type egressDNSInflight struct {
	done chan struct{}
	resp firecracker.DomainDNSResponse
	err  error
}

type egressDNSRuntime struct {
	mu        sync.Mutex
	closed    bool
	listeners map[string]*egressDNSBinding
	cache     map[egressDNSCacheKey]egressDNSCacheEntry
	inflight  map[egressDNSCacheKey]*egressDNSInflight
	wg        sync.WaitGroup
	ctx       context.Context
	cancel    context.CancelFunc

	listen func(slot int, handler egressdns.QueryHandler) (slotDNSListener, error)
	query  func(ctx context.Context, helper, id string, slot int, req firecracker.DomainDNSRequest) (firecracker.DomainDNSResponse, error)
}

var (
	defaultEgressDNSListen = listenSlotDNS
	defaultEgressDNSQuery  = firecracker.QueryDomainDNS
)

func listenSlotDNS(slot int, handler egressdns.QueryHandler) (slotDNSListener, error) {
	binding, err := firecracker.SlotDNSBindingFor(slot)
	if err != nil {
		return nil, err
	}
	return egressdns.ListenSlot(egressdns.SlotListenerConfig{
		ListenAddr:   binding.ListenAddr,
		BindDevice:   binding.Device,
		PinnedPeer:   binding.PeerAddr,
		Handler:      handler,
		MaxInFlight:  egressdns.DefaultMaxInFlight,
		QueryTimeout: egressdns.DefaultQueryTimeout,
	})
}

func newEgressDNSRuntime(parent context.Context) *egressDNSRuntime {
	ctx, cancel := context.WithCancel(parent)
	return &egressDNSRuntime{
		listeners: make(map[string]*egressDNSBinding),
		cache:     make(map[egressDNSCacheKey]egressDNSCacheEntry),
		inflight:  make(map[egressDNSCacheKey]*egressDNSInflight),
		ctx:       ctx,
		cancel:    cancel,
		listen:    defaultEgressDNSListen,
		query:     defaultEgressDNSQuery,
	}
}

func (d *egressDNSRuntime) cacheLookup(key egressDNSCacheKey, now time.Time) ([]byte, time.Time, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cache == nil {
		return nil, time.Time{}, false
	}
	entry, ok := d.cache[key]
	if !ok {
		return nil, time.Time{}, false
	}
	if !now.Before(entry.expiresAt) {
		delete(d.cache, key)
		return nil, time.Time{}, false
	}
	return slices.Clone(entry.reply), entry.expiresAt, true
}

func clampDNSReplyTTL(wire []byte, id uint16, expiresAt, now time.Time) []byte {
	out := slices.Clone(wire)
	if len(out) < 12 {
		return out
	}
	binary.BigEndian.PutUint16(out[:2], id)
	if expiresAt.IsZero() {
		return out
	}
	remSec := int64(expiresAt.Sub(now) / time.Second)
	if remSec < 1 {
		remSec = 1
	}
	maxTTL := uint32(min(remSec, int64(egressDNSCacheMaxTTL/time.Second)))
	var msg dnsmessage.Message
	if err := msg.Unpack(out); err != nil {
		return out
	}
	msg.Header.ID = id
	changed := false
	clamp := func(rrs []dnsmessage.Resource) {
		for idx := range rrs {
			if rrs[idx].Header.Type == dnsmessage.TypeOPT {
				continue
			}
			if rrs[idx].Header.TTL > maxTTL {
				rrs[idx].Header.TTL = maxTTL
				changed = true
			}
		}
	}
	clamp(msg.Answers)
	clamp(msg.Authorities)
	clamp(msg.Additionals)
	if !changed {
		return out
	}
	if packed, err := msg.Pack(); err == nil {
		return packed
	}
	return out
}

func (d *egressDNSRuntime) cacheStore(key egressDNSCacheKey, reply []byte, leaseExpiresAt, cutoff, now time.Time) {
	remaining := leaseExpiresAt.Sub(now)
	if remaining < egressDNSCacheMinLease || len(reply) < 12 {
		return
	}
	ttl := min(remaining/2, egressDNSCacheMaxTTL)
	exp := now.Add(ttl)
	if exp.After(cutoff) {
		exp = cutoff
	}
	if !exp.After(now) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	if d.cache == nil {
		d.cache = make(map[egressDNSCacheKey]egressDNSCacheEntry)
	}
	if len(d.cache) >= egressDNSCacheMaxEntries {
		for k, v := range d.cache {
			if !now.Before(v.expiresAt) {
				delete(d.cache, k)
			}
		}
		if len(d.cache) >= egressDNSCacheMaxEntries {
			var oldestKey egressDNSCacheKey
			var oldestExp time.Time
			first := true
			for k, v := range d.cache {
				if first || v.expiresAt.Before(oldestExp) {
					oldestKey = k
					oldestExp = v.expiresAt
					first = false
				}
			}
			if !first {
				delete(d.cache, oldestKey)
			}
		}
	}
	d.cache[key] = egressDNSCacheEntry{
		reply:     slices.Clone(reply),
		expiresAt: exp,
	}
}

func (d *egressDNSRuntime) purgeCacheBirthLocked(birth string) {
	for k := range d.cache {
		if k.birth == birth {
			delete(d.cache, k)
		}
	}
}

func (a *Agent) stopEgressDNS() {
	d := a.egressDNS
	if d == nil {
		return
	}
	d.cancel()
	d.mu.Lock()
	d.closed = true
	active := make([]*egressDNSBinding, 0, len(d.listeners))
	for birth, entry := range d.listeners {
		active = append(active, entry)
		delete(d.listeners, birth)
	}
	clear(d.cache)
	d.mu.Unlock()
	for _, entry := range active {
		_ = entry.listener.Close()
	}
	d.wg.Wait()
}

// authorizeEgressDNSQuery checks the live node journal, applied slot receipt,
// execution owner, integrity fence, binding phase, and wall-clock deadline
// before any guest DNS packet may invoke the root net-dns helper.
func (a *Agent) authorizeEgressDNSQuery(slot int, birth string) (egressDNSAuth, bool) {
	if slot < 1 || slot > 32767 || birth == "" {
		return egressDNSAuth{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return egressDNSAuth{}, false
	}
	var raw []byte
	if a.journal.db.QueryRow("SELECT value FROM authority WHERE key=?", "egressSlot:"+strconv.Itoa(slot)).Scan(&raw) != nil {
		return egressDNSAuth{}, false
	}
	var binding egressSlotBinding
	if strictPersisted(raw, &binding) != nil || binding.Version != 1 || binding.Receipt.Validate() != nil || binding.Receipt.Birth != birth {
		return egressDNSAuth{}, false
	}
	instance, phase, err := a.journal.cachedInstance(binding.SandboxID)
	if err != nil || instance.Owner != binding.Owner || instance.Egress.Digest != binding.Receipt.PolicyDigest || (len(instance.Egress.Domains) == 0 && !instance.Egress.HasBroker()) {
		return egressDNSAuth{}, false
	}
	if a.egressIntegrityFencedLocked(instance.ID) {
		return egressDNSAuth{}, false
	}
	if instance.ExpiresAt.IsZero() || a.instanceExpired(instance) {
		return egressDNSAuth{}, false
	}
	switch phase {
	case "ready", "starting":
		// Live running sandbox or cold/restore boot before ready transition.
	case "suspension-pending":
		rec, serr := a.suspension(instance.ID)
		if serr != nil || (rec.Stage != "resume-intent" && rec.Stage != "restore-intent" && rec.Stage != "restored" && rec.Stage != "running") {
			return egressDNSAuth{}, false
		}
	default:
		// Refuse paused, hibernated, removing, cancelling, terminal, or unknown phases.
		return egressDNSAuth{}, false
	}
	var directDNS []netip.AddrPort
	if len(instance.Egress.Domains) == 0 && len(instance.Egress.Effective) > 0 && len(instance.Egress.DNS) > 0 {
		for _, r := range instance.Egress.DNS {
			ap := netip.AddrPortFrom(r.CIDR.Addr(), 53)
			if !slices.Contains(directDNS, ap) {
				directDNS = append(directDNS, ap)
			}
		}
	}
	return egressDNSAuth{
		id:               instance.ID,
		receipt:          binding.Receipt,
		expiresAt:        instance.ExpiresAt,
		hasDomains:       len(instance.Egress.Domains) > 0,
		ipv6:             instance.Egress.IPv6,
		domains:          slices.Clone(instance.Egress.Domains),
		domainDeny:       slices.Clone(instance.Egress.DomainDeny),
		credentialRoutes: append([]string(nil), instance.Egress.CredentialRoutes...),
		brokerHosts:      append([]string(nil), instance.Egress.BrokerHosts...),
		directDNS:        directDNS,
	}, true
}

func (a *Agent) handleEgressDNSQuery(qctx context.Context, slot int, birth, helper string, wire []byte, tcp bool) ([]byte, error) {
	d := a.egressDNS
	if d == nil {
		reply, _ := egressdns.BuildErrorReplyFromWire(wire, tcp, dnsmessage.RCodeServerFailure)
		return reply, nil
	}
	callCtx, cancel := context.WithCancel(qctx)
	stop := context.AfterFunc(d.ctx, cancel)
	defer stop()
	defer cancel()

	auth, ok := a.authorizeEgressDNSQuery(slot, birth)
	if !ok {
		reply, _ := egressdns.BuildErrorReplyFromWire(wire, tcp, dnsmessage.RCodeRefused)
		return reply, nil
	}
	activeDynHosts := a.activeDynamicBrokerHosts(auth.id)
	if len(auth.credentialRoutes) > 0 || len(activeDynHosts) > 0 || len(auth.brokerHosts) > 0 {
		// Enforce DomainDeny precedence BEFORE synthetic wildcard matching so a
		// denied subdomain under a wildcard network.rule never resolves to the broker.
		if len(auth.domainDeny) > 0 {
			if q, parseErr := egressdns.ParseQuery(wire, tcp); parseErr == nil && egress.DomainDenied(q.CanonicalName, auth.domains, auth.domainDeny) {
				reply, _ := egressdns.BuildEmptyReply(q, dnsmessage.RCodeRefused, false)
				return reply, nil
			}
		}
		if len(auth.credentialRoutes) > 0 || len(activeDynHosts) > 0 {
			synthetic := a.brokerSyntheticHostsFor(auth.credentialRoutes, activeDynHosts)
			res, matched, _ := egressdns.ResolveSyntheticQuery(wire, tcp, synthetic, egressdns.DefaultSyntheticTTL, !auth.hasDomains && len(auth.directDNS) == 0)
			if matched {
				return res.Reply, nil
			}
		}
		// Fail closed for persisted BrokerHosts whose RAM-only dynamic secret
		// session is absent (for example after hibernate resume or daemon
		// restart before updateNetwork re-provisions secrets): never fall
		// through to unbrokered direct upstream DNS.
		if len(auth.brokerHosts) > 0 {
			if q, parseErr := egressdns.ParseQuery(wire, tcp); parseErr == nil {
				for _, pat := range auth.brokerHosts {
					if egress.DomainMatches(q.CanonicalName, pat) {
						reply, _ := egressdns.BuildEmptyReply(q, dnsmessage.RCodeRefused, false)
						return reply, nil
					}
				}
			}
		}
	}
	if !auth.hasDomains {
		if len(auth.directDNS) > 0 {
			q, parseErr := egressdns.ParseQuery(wire, tcp)
			if parseErr != nil {
				rcode := dnsmessage.RCodeFormatError
				if errors.Is(parseErr, egressdns.ErrUnsupportedQType) {
					rcode = dnsmessage.RCodeRefused
				}
				reply, _ := egressdns.BuildEmptyReply(q, rcode, false)
				return reply, nil
			}
			if q.Type == dnsmessage.TypeAAAA && !auth.ipv6 {
				reply, _ := egressdns.BuildEmptyReply(q, dnsmessage.RCodeSuccess, false)
				return reply, nil
			}
			var idBuf [2]byte
			if _, rerr := rand.Read(idBuf[:]); rerr != nil {
				reply, _ := egressdns.BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
				return reply, nil
			}
			upID := binary.BigEndian.Uint16(idBuf[:])
			upWire, berr := egressdns.BuildUpstreamQuery(upID, q.CanonicalName, q.Type)
			if berr != nil {
				reply, _ := egressdns.BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
				return reply, nil
			}
			tr, terr := egressdns.NewNumericTransport(auth.directDNS, egressdns.DefaultUpstreamTimeout)
			if terr != nil {
				reply, _ := egressdns.BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
				return reply, nil
			}
			respWire, exErr := tr.Exchange(callCtx, upWire)
			if exErr != nil {
				if callCtx.Err() != nil {
					return nil, callCtx.Err()
				}
				reply, _ := egressdns.BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
				return reply, nil
			}
			if len(respWire) < 12 || binary.BigEndian.Uint16(respWire[:2]) != upID {
				reply, _ := egressdns.BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
				return reply, nil
			}
			if !tcp && len(respWire) > egressdns.MaxUDPResponseBytes {
				reply, _ := egressdns.BuildEmptyReply(q, dnsmessage.RCodeSuccess, true)
				return reply, nil
			}
			out := slices.Clone(respWire)
			binary.BigEndian.PutUint16(out[:2], q.ID)
			return out, nil
		}
		reply, _ := egressdns.BuildErrorReplyFromWire(wire, tcp, dnsmessage.RCodeRefused)
		return reply, nil
	}
	parsedQ, parsedErr := egressdns.ParseQuery(wire, tcp)
	if parsedErr == nil && parsedQ.Type == dnsmessage.TypeAAAA && !auth.ipv6 {
		reply, _ := egressdns.BuildEmptyReply(parsedQ, dnsmessage.RCodeSuccess, false)
		return reply, nil
	}
	var (
		cacheKey egressDNSCacheKey
		leader   *egressDNSInflight
		follower *egressDNSInflight
	)
	if parsedErr == nil {
		cacheKey = egressDNSCacheKey{
			birth:        auth.receipt.Birth,
			policyDigest: auth.receipt.PolicyDigest,
			generation:   auth.receipt.Generation,
			qname:        parsedQ.RawName.String(),
			qtype:        parsedQ.Type,
			rd:           parsedQ.RecursionDesired,
			tcp:          tcp,
		}
		now := a.wallTime()
		if cached, expAt, hit := d.cacheLookup(cacheKey, now); hit && len(cached) >= 12 {
			return clampDNSReplyTTL(cached, parsedQ.ID, expAt, now), nil
		}
		// Coalesce concurrent cold queries for the exact same (birth, policy,
		// generation, qname, qtype, tcp) tuple so bursts do not stampede slotLock.
		d.mu.Lock()
		if d.inflight == nil {
			d.inflight = make(map[egressDNSCacheKey]*egressDNSInflight)
		}
		if existing, ok := d.inflight[cacheKey]; ok {
			follower = existing
		} else {
			leader = &egressDNSInflight{done: make(chan struct{})}
			d.inflight[cacheKey] = leader
		}
		d.mu.Unlock()
	}
	if follower != nil {
		select {
		case <-follower.done:
			if follower.err == nil && len(follower.resp.Reply) >= 12 {
				return clampDNSReplyTTL(follower.resp.Reply, parsedQ.ID, follower.resp.LeaseExpiresAt, a.wallTime()), nil
			}
			if callCtx.Err() != nil {
				return nil, callCtx.Err()
			}
			reply, _ := egressdns.BuildErrorReplyFromWire(wire, tcp, dnsmessage.RCodeServerFailure)
			return reply, nil
		case <-callCtx.Done():
			return nil, callCtx.Err()
		}
	}
	req := firecracker.DomainDNSRequest{
		Version:         1,
		Receipt:         auth.receipt,
		ExecutionCutoff: auth.expiresAt,
		Query:           wire,
		TCP:             tcp,
	}
	resp, err := d.query(a.cfg.Worker.HelperContext(callCtx), helper, auth.id, slot, req)
	if leader != nil {
		leader.resp = resp
		leader.err = err
		d.mu.Lock()
		delete(d.inflight, cacheKey)
		d.mu.Unlock()
		close(leader.done)
	}
	if err != nil {
		if errors.Is(err, firecracker.ErrNetworkIntegrity) {
			a.mu.Lock()
			_ = a.fenceEgressIntegrityLocked(auth.id)
			a.mu.Unlock()
		}
		if callCtx.Err() != nil {
			return nil, callCtx.Err()
		}
		reply, _ := egressdns.BuildErrorReplyFromWire(wire, tcp, dnsmessage.RCodeServerFailure)
		return reply, nil
	}
	if parsedErr == nil && resp.RCode == 0 && !resp.LeaseExpiresAt.IsZero() && len(resp.Reply) >= 12 {
		d.cacheStore(cacheKey, resp.Reply, resp.LeaseExpiresAt, auth.expiresAt, a.wallTime())
	}
	return resp.Reply, nil
}

// attachEgressDNS binds one unprivileged per-slot DNS listener before guest
// execution for domain-bearing captures. Numeric-only captures attach no DNS
// listener and incur zero extra sockets or goroutines.
func (a *Agent) attachEgressDNS(ctx context.Context, helper, id string, slot int, receipt firecracker.NetworkReceipt) error {
	d := a.egressDNS
	if d == nil {
		return errors.New("egress DNS runtime unavailable")
	}
	if slot < 1 || slot > 32767 || receipt.Validate() != nil {
		return errors.Join(firecracker.ErrNetworkIntegrity, errors.New("invalid egress DNS receipt"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	closed := a.closed
	instance, phase, readErr := a.journal.cachedInstance(id)
	fenced := a.egressIntegrityFencedLocked(id)
	a.mu.Unlock()
	if closed {
		return ErrClosed
	}
	if readErr != nil || bindingTerminal(phase) || instance.Egress.Digest != receipt.PolicyDigest {
		return errors.Join(firecracker.ErrNetworkIntegrity, errors.New("egress DNS binding mismatch"))
	}
	if len(instance.Egress.Domains) == 0 && !instance.Egress.HasBroker() {
		return nil
	}
	if fenced {
		return errors.Join(firecracker.ErrNetworkIntegrity, errors.New("egress DNS integrity fenced"))
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return ErrClosed
	}
	if existing, ok := d.listeners[receipt.Birth]; ok && existing.id == id && existing.slot == slot {
		d.mu.Unlock()
		return nil
	}
	var stale []*egressDNSBinding
	for otherBirth, other := range d.listeners {
		if other.slot == slot && otherBirth != receipt.Birth {
			stale = append(stale, other)
			delete(d.listeners, otherBirth)
			d.purgeCacheBirthLocked(otherBirth)
		}
	}
	listenFn := d.listen
	d.mu.Unlock()

	for _, prev := range stale {
		_ = prev.listener.Close()
	}

	birth := receipt.Birth
	ln, err := listenFn(slot, func(qctx context.Context, wire []byte, tcp bool) ([]byte, error) {
		return a.handleEgressDNSQuery(qctx, slot, birth, helper, wire, tcp)
	})
	if err != nil {
		return err
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		_ = ln.Close()
		return ErrClosed
	}
	if existing, ok := d.listeners[birth]; ok {
		d.mu.Unlock()
		_ = ln.Close()
		if existing.id == id && existing.slot == slot {
			return nil
		}
		return errors.Join(firecracker.ErrNetworkIntegrity, errors.New("duplicate egress DNS birth"))
	}
	d.listeners[birth] = &egressDNSBinding{
		id:       id,
		slot:     slot,
		birth:    birth,
		helper:   helper,
		listener: ln,
	}
	d.mu.Unlock()
	return nil
}

func (a *Agent) detachEgressDNS(slot int, birth string) {
	d := a.egressDNS
	if d == nil || birth == "" {
		return
	}
	d.mu.Lock()
	entry := d.listeners[birth]
	if entry != nil && (slot == 0 || entry.slot == slot) {
		delete(d.listeners, birth)
		d.purgeCacheBirthLocked(birth)
	} else {
		entry = nil
	}
	d.mu.Unlock()
	if entry != nil {
		_ = entry.listener.Close()
	}
}

// retireEgressDNSBindingLocked removes any per-slot DNS listeners for id while
// the caller holds a.mu, closing them asynchronously on d.wg so Close() never
// deadlocks against in-flight handlers reading the journal under a.mu.
func (a *Agent) retireEgressDNSBindingLocked(id string) {
	d := a.egressDNS
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	var removed []*egressDNSBinding
	for birth, entry := range d.listeners {
		if entry.id == id {
			removed = append(removed, entry)
			delete(d.listeners, birth)
			d.purgeCacheBirthLocked(birth)
		}
	}
	if len(removed) > 0 {
		d.wg.Add(1)
	}
	d.mu.Unlock()
	if len(removed) > 0 {
		go func() {
			defer d.wg.Done()
			for _, entry := range removed {
				_ = entry.listener.Close()
			}
		}()
	}
}
