package nodeagent

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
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
	helperID string
	slot     int
	birth    string
	helper   string
	listener slotDNSListener
	audit    dnsAuditIdentity // guarded by egressDNSRuntime.mu, including during drain
}

type egressDNSAuth struct {
	id               string
	owner            string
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
	reply     []byte // immutable once cached
	expiresAt time.Time
}

const (
	maxDNSCacheEntriesPerBirth = 64
	maxDNSCacheEntriesGlobal   = 2048
	egressDNSCacheMaxTTL       = 15 * time.Second
	egressDNSCacheMinLease     = 2 * time.Second
)

type egressDNSInflightKey struct {
	query   egressDNSCacheKey
	binding *egressDNSBinding // one listener lifetime, even if a birth is reattached
}

type egressDNSInflight struct {
	done chan struct{}
	resp firecracker.DomainDNSResponse
	err  error
}

type egressDNSRuntime struct {
	mu           sync.Mutex
	closed       bool
	listeners    map[string]*egressDNSBinding
	cache        map[string]map[egressDNSCacheKey]egressDNSCacheEntry
	globalCount  int
	inflight     map[egressDNSInflightKey]*egressDNSInflight
	wg           sync.WaitGroup
	ctx          context.Context
	cancel       context.CancelFunc
	audit        dnsAuditWindow
	auditStarted bool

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
		cache:     make(map[string]map[egressDNSCacheKey]egressDNSCacheEntry),
		inflight:  make(map[egressDNSInflightKey]*egressDNSInflight),
		ctx:       ctx,
		cancel:    cancel,
		listen:    defaultEgressDNSListen,
		query:     defaultEgressDNSQuery,
	}
}

func (d *egressDNSRuntime) cacheLookupLocked(key egressDNSCacheKey, now time.Time) (egressDNSCacheEntry, bool) {
	bucket := d.cache[key.birth]
	entry, ok := bucket[key]
	if !ok {
		return egressDNSCacheEntry{}, false
	}
	if !now.Before(entry.expiresAt) {
		d.deleteCacheEntryLocked(bucket, key)
		return egressDNSCacheEntry{}, false
	}
	return entry, true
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

func (d *egressDNSRuntime) cacheStoreLocked(key egressDNSCacheKey, reply []byte, leaseExpiresAt, cutoff, now time.Time) {
	remaining := leaseExpiresAt.Sub(now)
	if remaining < egressDNSCacheMinLease || len(reply) < 12 {
		return
	}
	exp := now.Add(min(remaining/2, egressDNSCacheMaxTTL))
	if exp.After(cutoff) {
		exp = cutoff
	}
	if !exp.After(now) {
		return
	}

	bucket := d.cache[key.birth]
	entry := egressDNSCacheEntry{reply: slices.Clone(reply), expiresAt: exp}
	if _, replace := bucket[key]; replace {
		bucket[key] = entry
		return
	}
	if len(bucket) == maxDNSCacheEntriesPerBirth {
		d.evictOldestCacheEntryLocked(bucket)
	} else if d.globalCount == maxDNSCacheEntriesGlobal {
		for _, entries := range d.cache {
			for k, e := range entries {
				if !now.Before(e.expiresAt) {
					d.deleteCacheEntryLocked(entries, k)
				}
			}
		}
		bucket = d.cache[key.birth]
		if d.globalCount == maxDNSCacheEntriesGlobal {
			d.evictOldestCacheEntryLocked(bucket)
		}
	}
	if bucket == nil {
		bucket = make(map[egressDNSCacheKey]egressDNSCacheEntry)
	}
	bucket[key] = entry
	d.cache[key.birth] = bucket
	d.globalCount++
}

func (d *egressDNSRuntime) evictOldestCacheEntryLocked(preferred map[egressDNSCacheKey]egressDNSCacheEntry) {
	var oldestKey egressDNSCacheKey
	var oldestExp time.Time
	consider := func(entries map[egressDNSCacheKey]egressDNSCacheEntry) {
		for k, e := range entries {
			if oldestExp.IsZero() || e.expiresAt.Before(oldestExp) {
				oldestKey, oldestExp = k, e.expiresAt
			}
		}
	}
	if len(preferred) != 0 {
		consider(preferred)
	} else {
		for _, entries := range d.cache {
			consider(entries)
		}
	}
	d.deleteCacheEntryLocked(d.cache[oldestKey.birth], oldestKey)
}

func (d *egressDNSRuntime) deleteCacheEntryLocked(bucket map[egressDNSCacheKey]egressDNSCacheEntry, key egressDNSCacheKey) {
	delete(bucket, key)
	d.globalCount--
	if len(bucket) == 0 {
		delete(d.cache, key.birth)
	}
}

func (d *egressDNSRuntime) purgeCacheBirthLocked(birth string) {
	d.globalCount -= len(d.cache[birth])
	delete(d.cache, birth)
}

func (d *egressDNSRuntime) activeBindingLocked(binding *egressDNSBinding, slot int, auth egressDNSAuth) bool {
	return !d.closed && binding != nil && d.listeners[auth.receipt.Birth] == binding &&
		binding.slot == slot && binding.id == auth.id && binding.audit.policyDigest == auth.receipt.PolicyDigest &&
		binding.audit.generation == auth.receipt.Generation
}

func (d *egressDNSRuntime) updateBindingAuditLocked(binding *egressDNSBinding, audit dnsAuditIdentity) {
	if binding.audit.policyDigest != audit.policyDigest || binding.audit.generation != audit.generation {
		d.purgeCacheBirthLocked(binding.birth)
	}
	binding.audit = audit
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
	d.globalCount = 0
	d.mu.Unlock()
	for _, entry := range active {
		_ = entry.listener.Close()
	}
	d.wg.Wait()
	d.audit.flush(a.dnsAuditStore(), "")
}

// authorizeEgressDNSQuery checks the live node journal, applied slot receipt,
// execution owner, integrity fence, binding phase, and wall-clock deadline
// before any guest DNS packet may invoke the root net-dns helper.
func (a *Agent) authorizeEgressDNSQuery(ctx context.Context, slot int, birth string) (egressDNSAuth, bool) {
	if slot < 1 || slot > 32767 || birth == "" {
		return egressDNSAuth{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || a.selfFenced.Load() {
		return egressDNSAuth{}, false
	}
	binding, ok := a.journal.cachedEgressSlot(ctx, slot)
	if !ok || binding.Receipt.Birth != birth {
		return egressDNSAuth{}, false
	}
	instance, phase, err := a.journal.cachedInstance(ctx, binding.SandboxID)
	if err != nil || instance.ID != binding.SandboxID || instance.Owner != binding.Owner || instance.Egress.Digest != binding.Receipt.PolicyDigest || (len(instance.Egress.Domains) == 0 && !instance.Egress.HasBroker()) {
		return egressDNSAuth{}, false
	}
	auth := egressDNSAuth{id: instance.ID, owner: instance.Owner.NodeID, receipt: binding.Receipt}
	if a.custodyUnknown[instance.ID] || a.egressIntegrityFencedLocked(instance.ID) {
		return auth, false
	}
	if instance.ExpiresAt.IsZero() || a.instanceExpired(instance) {
		return auth, false
	}
	switch phase {
	case "ready", "starting":
		// Live running sandbox or cold/restore boot before ready transition.
	case "suspension-pending":
		rec, serr := a.suspension(instance.ID)
		if serr != nil || (rec.Stage != "resume-intent" && rec.Stage != "restore-intent" && rec.Stage != "restored" && rec.Stage != "running") {
			return auth, false
		}
	default:
		// Refuse paused, hibernated, removing, cancelling, terminal, or unknown phases.
		return auth, false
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
		id:               auth.id,
		owner:            auth.owner,
		receipt:          auth.receipt,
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

func (a *Agent) handleEgressDNSQuery(qctx context.Context, slot int, birth, helper string, wire []byte, tcp bool, attached ...*egressDNSBinding) ([]byte, error) {
	d := a.egressDNS
	if d == nil {
		reply, _ := egressdns.BuildErrorReplyFromWire(wire, tcp, dnsmessage.RCodeServerFailure)
		return reply, nil
	}
	auth, ok := a.authorizeEgressDNSQuery(qctx, slot, birth)
	if ok {
		return a.handleAuthorizedDNSQuery(qctx, slot, helper, auth, wire, tcp, attached...)
	}
	identity := a.dnsIdentity(auth.id, auth.owner, slot, auth.receipt)
	if auth.id == "" {
		// Only for auditing refusals, never for issuing leases. The callback
		// retains the same binding through listener publication and drain.
		d.mu.Lock()
		if entry := d.listeners[birth]; entry != nil && entry.slot == slot {
			identity = entry.audit
		} else if len(attached) != 0 {
			identity = attached[0].audit
		}
		d.mu.Unlock()
	}
	q, parseErr := egressdns.ParseQuery(wire, tcp)
	a.recordDNSRefusal(identity, tcp, q, parseErr, "unauthorized")
	return dnsRefusedReply(q, wire, dnsmessage.RCodeRefused)
}

func dnsRefusedReply(q egressdns.Query, wire []byte, code dnsmessage.RCode) ([]byte, error) {
	if len(wire) < 12 {
		return nil, nil
	}
	if q.ID == 0 {
		q.ID = binary.BigEndian.Uint16(wire[:2])
	}
	return egressdns.BuildEmptyReply(q, code, false)
}

func (a *Agent) handleAuthorizedDNSQuery(qctx context.Context, slot int, helper string, auth egressDNSAuth, wire []byte, tcp bool, attached ...*egressDNSBinding) ([]byte, error) {
	d := a.egressDNS
	identity := a.dnsIdentity(auth.id, auth.owner, slot, auth.receipt)
	q, parseErr := egressdns.ParseQuery(wire, tcp)
	refuse := func(reason string, code dnsmessage.RCode) ([]byte, error) {
		a.recordDNSRefusal(identity, tcp, q, parseErr, reason)
		return dnsRefusedReply(q, wire, code)
	}
	if parseErr != nil {
		if errors.Is(parseErr, egressdns.ErrUnsupportedQType) {
			return refuse("unsupported_qtype", dnsmessage.RCodeRefused)
		}
		return refuse("malformed_query", dnsmessage.RCodeFormatError)
	}
	if egress.DomainDenied(q.CanonicalName, auth.domains, auth.domainDeny) {
		return refuse("domain_denied", dnsmessage.RCodeRefused)
	}

	activeDynHosts := a.activeDynamicBrokerHosts(auth.id)
	if len(auth.credentialRoutes) > 0 || len(activeDynHosts) > 0 {
		synthetic := a.brokerSyntheticHostsFor(auth.credentialRoutes, activeDynHosts)
		if res, matched, _ := egressdns.ResolveSyntheticQuery(wire, tcp, synthetic, egressdns.DefaultSyntheticTTL, false); matched {
			return res.Reply, nil
		}
	}
	// Persisted BrokerHosts without an active synthetic route never fall
	// through to unbrokered upstream DNS, including in broker-only policies.
	for _, pat := range auth.brokerHosts {
		if egress.DomainMatches(q.CanonicalName, pat) {
			return refuse("broker_unprovisioned", dnsmessage.RCodeRefused)
		}
	}
	if auth.hasDomains {
		policy := egress.Captured{Domains: auth.domains, DomainDeny: auth.domainDeny}
		if _, _, allowed := policy.DomainGrantsForName(q.CanonicalName); !allowed {
			return refuse("domain_not_permitted", dnsmessage.RCodeRefused)
		}
	} else if len(auth.directDNS) == 0 {
		return refuse("domain_not_permitted", dnsmessage.RCodeRefused)
	}
	if q.Type == dnsmessage.TypeAAAA && !auth.ipv6 {
		return egressdns.BuildEmptyReply(q, dnsmessage.RCodeSuccess, false)
	}
	callCtx, cancel := context.WithCancel(qctx)
	stop := context.AfterFunc(d.ctx, cancel)
	defer stop()
	defer cancel()
	if !auth.hasDomains {
		return forwardNumericDNS(callCtx, q, tcp, auth.directDNS)
	}
	cacheKey := egressDNSCacheKey{
		birth:        auth.receipt.Birth,
		policyDigest: auth.receipt.PolicyDigest,
		generation:   auth.receipt.Generation,
		qname:        q.RawName.String(),
		qtype:        q.Type,
		rd:           q.RecursionDesired,
		tcp:          tcp,
	}
	// Coalesce cold queries to avoid stampeding slotLock. Each waiting guest
	// query still receives and records the same refusal independently.
	finish := func(resp firecracker.DomainDNSResponse, err error, shared bool) ([]byte, error) {
		if errors.Is(err, firecracker.ErrDomainSetFull) {
			a.recordDNSRefusal(identity, tcp, q, nil, "domain_set_full")
			if callCtx.Err() != nil {
				return nil, callCtx.Err()
			}
			return egressdns.BuildEmptyReply(q, dnsmessage.RCodeRefused, false)
		}
		if callCtx.Err() != nil {
			return nil, callCtx.Err()
		}
		if err != nil || (shared && len(resp.Reply) < 12) {
			return egressdns.BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
		}
		// The helper's selected-name gate also passed and its strict upstream
		// parser never passes through REFUSED. Its remaining policy refusal is
		// an address that cannot receive a lease.
		if resp.RCode == uint16(dnsmessage.RCodeRefused) {
			a.recordDNSRefusal(identity, tcp, q, nil, "protected_destination")
		}
		if shared {
			return clampDNSReplyTTL(resp.Reply, q.ID, resp.LeaseExpiresAt, a.wallTime()), nil
		}
		return resp.Reply, nil
	}
	now := a.wallTime()
	d.mu.Lock()
	binding := d.listeners[cacheKey.birth]
	if len(attached) != 0 {
		binding = attached[0]
	}
	active := d.activeBindingLocked(binding, slot, auth)
	if active {
		if entry, hit := d.cacheLookupLocked(cacheKey, now); hit {
			d.mu.Unlock()
			exp := entry.expiresAt
			if auth.expiresAt.Before(exp) {
				exp = auth.expiresAt
			}
			return clampDNSReplyTTL(entry.reply, q.ID, exp, now), nil
		}
	}
	inflightKey := egressDNSInflightKey{query: cacheKey, binding: binding}
	if follower := d.inflight[inflightKey]; follower != nil {
		d.mu.Unlock()
		select {
		case <-follower.done:
			return finish(follower.resp, follower.err, true)
		case <-callCtx.Done():
			return nil, callCtx.Err()
		}
	}
	leader := &egressDNSInflight{done: make(chan struct{})}
	d.inflight[inflightKey] = leader
	d.mu.Unlock()
	req := firecracker.DomainDNSRequest{
		Version:         1,
		Receipt:         auth.receipt,
		ExecutionCutoff: auth.expiresAt,
		Query:           wire,
		TCP:             tcp,
	}
	helperID := auth.id
	if binding == nil {
		helperID = a.nativeIDFor(auth.id)
	} else if binding.id == auth.id && binding.slot == slot {
		helperID = cmp.Or(binding.helperID, auth.id)
	}
	resp, err := d.query(a.cfg.Worker.HelperContext(callCtx), helper, helperID, slot, req)
	cacheable := active && err == nil && resp.RCode == 0 && !resp.LeaseExpiresAt.IsZero()
	var completedAt time.Time
	if cacheable {
		completedAt = a.wallTime()
	}
	leader.resp, leader.err = resp, err
	d.mu.Lock()
	// Detach may have removed this binding, or a policy update may have
	// changed its receipt while the helper was resolving upstream.
	if cacheable && d.activeBindingLocked(binding, slot, auth) {
		d.cacheStoreLocked(cacheKey, resp.Reply, resp.LeaseExpiresAt, auth.expiresAt, completedAt)
	}
	delete(d.inflight, inflightKey)
	d.mu.Unlock()
	close(leader.done)
	if errors.Is(err, firecracker.ErrNetworkIntegrity) {
		a.mu.Lock()
		_ = a.fenceEgressIntegrityLocked(auth.id)
		a.mu.Unlock()
	}
	return finish(resp, err, false)
}

func forwardNumericDNS(ctx context.Context, q egressdns.Query, tcp bool, resolvers []netip.AddrPort) ([]byte, error) {
	var idBuf [2]byte
	if _, err := rand.Read(idBuf[:]); err != nil {
		return egressdns.BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
	}
	upID := binary.BigEndian.Uint16(idBuf[:])
	upWire, err := egressdns.BuildUpstreamQuery(upID, q.CanonicalName, q.Type)
	if err != nil {
		return egressdns.BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
	}
	tr, err := egressdns.NewNumericTransport(resolvers, egressdns.DefaultUpstreamTimeout)
	if err != nil {
		return egressdns.BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
	}
	respWire, err := tr.Exchange(ctx, upWire)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return egressdns.BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
	}
	if len(respWire) < 12 || binary.BigEndian.Uint16(respWire[:2]) != upID {
		return egressdns.BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
	}
	if !tcp && len(respWire) > egressdns.MaxUDPResponseBytes {
		return egressdns.BuildEmptyReply(q, dnsmessage.RCodeSuccess, true)
	}
	out := slices.Clone(respWire)
	binary.BigEndian.PutUint16(out[:2], q.ID)
	return out, nil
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
		d.updateBindingAuditLocked(existing, a.dnsIdentity(id, instance.Owner.NodeID, slot, receipt))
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
	store := a.dnsAuditStore()
	d.startDNSAuditLocked(store)
	// A listener may accept a query before it is published in listeners.
	// Stop must wait for an in-progress attach to publish or close it.
	d.wg.Add(1)
	listenFn := d.listen
	d.mu.Unlock()
	defer d.wg.Done()

	for _, prev := range stale {
		d.closeDNSBinding(store, prev)
	}

	birth := receipt.Birth
	binding := &egressDNSBinding{
		id: id, helperID: a.nativeIDFor(id), slot: slot, birth: birth, helper: helper,
		audit: a.dnsIdentity(id, instance.Owner.NodeID, slot, receipt),
	}
	ln, err := listenFn(slot, func(qctx context.Context, wire []byte, tcp bool) ([]byte, error) {
		return a.handleEgressDNSQuery(qctx, slot, birth, binding.helper, wire, tcp, binding)
	})
	if err != nil {
		return err
	}

	a.mu.Lock()
	d.mu.Lock()
	if d.closed || a.closed || a.selfFenced.Load() {
		d.mu.Unlock()
		a.mu.Unlock()
		_ = ln.Close()
		return ErrClosed
	}
	if existing, ok := d.listeners[birth]; ok {
		same := existing.id == id && existing.slot == slot
		if same && existing.audit.generation < receipt.Generation {
			d.updateBindingAuditLocked(existing, binding.audit)
		}
		d.mu.Unlock()
		a.mu.Unlock()
		_ = ln.Close()
		if same {
			return nil
		}
		return errors.Join(firecracker.ErrNetworkIntegrity, errors.New("duplicate egress DNS birth"))
	}
	binding.listener = ln
	d.listeners[birth] = binding
	d.mu.Unlock()
	a.mu.Unlock()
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
		d.wg.Add(1)
	} else {
		entry = nil
	}
	d.mu.Unlock()
	if entry != nil {
		defer d.wg.Done()
		d.closeDNSBinding(a.dnsAuditStore(), entry)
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
		store := a.dnsAuditStore()
		go func() {
			defer d.wg.Done()
			for _, entry := range removed {
				d.closeDNSBinding(store, entry)
			}
		}()
	}
}
