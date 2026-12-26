package nodeagent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/egress/nflog"
	"github.com/cwj2001/cellglen/internal/egressaudit"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsAuditFlushInterval   = time.Second
	maxDNSAuditKeysPerBirth = 64
	maxDNSAuditKeysTotal    = 4096
	dnsAuditPutTimeout      = 500 * time.Millisecond
)

type dnsAuditIdentity struct {
	sandboxID, owner, birth, bootID, policyDigest string
	generation                                    uint32
	slot                                          int
}

func (a *Agent) dnsIdentity(id, owner string, slot int, receipt firecracker.NetworkReceipt) dnsAuditIdentity {
	return dnsAuditIdentity{id, owner, receipt.Birth, a.bootID, receipt.PolicyDigest, receipt.Generation, slot}
}

type dnsAuditKey struct {
	identity             dnsAuditIdentity
	protocol             string
	qname, qtype, reason string
}

type dnsAuditBucket struct {
	first, last time.Time
	count       uint64
}

func (b *dnsAuditBucket) add(now time.Time) {
	if b.count == 0 || now.Before(b.first) {
		b.first = now
	}
	if b.count == 0 || now.After(b.last) {
		b.last = now
	}
	b.count++
}

type dnsAuditBirth struct {
	keys        map[dnsAuditKey]*dnsAuditBucket
	overflowKey dnsAuditKey
	overflow    dnsAuditBucket
}

type dnsAuditWindow struct {
	mu       sync.Mutex
	births   map[string]*dnsAuditBirth
	used     int // regular keys plus one reserved overflow key per admitted birth
	draining int // capacity still held by the immutable flush snapshot
	flushMu  sync.Mutex
}

// record performs a bounded number of map operations and never waits for IO.
// Reserving overflow capacity before admitting regular keys prevents new
// identities from bypassing the global cap when the window is already full.
func (w *dnsAuditWindow) record(k dnsAuditKey, now time.Time) (suppressed bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	birth := w.births[k.identity.birth]
	if birth == nil {
		if w.used+w.draining == maxDNSAuditKeysTotal {
			return true
		}
		if w.births == nil {
			w.births = make(map[string]*dnsAuditBirth)
		}
		birth = &dnsAuditBirth{}
		w.births[k.identity.birth] = birth
		w.used++
	}
	if b := birth.keys[k]; b != nil {
		b.add(now)
		return false
	}
	if len(birth.keys) < maxDNSAuditKeysPerBirth && w.used+w.draining < maxDNSAuditKeysTotal {
		if birth.keys == nil {
			birth.keys = make(map[dnsAuditKey]*dnsAuditBucket)
		}
		b := &dnsAuditBucket{}
		b.add(now)
		birth.keys[k] = b
		w.used++
		return false
	}
	if birth.overflow.count == 0 {
		k.qname, k.qtype = "_overflow_", "OTHER"
		birth.overflowKey = k
	}
	// One overflow bucket represents mixed query details with the first
	// sample's protocol/reason. Never merge across an ownership or policy change.
	if birth.overflowKey.identity == k.identity {
		birth.overflow.add(now)
	}
	return true
}

func dnsAuditQuestion(q egressdns.Query, err error) (name, qtype string) {
	if errors.Is(err, egressdns.ErrUnsupportedQType) {
		// The parser has established the question but did not canonicalize its
		// name. Allow common service labels such as _sip without storing raw bytes.
		name = strings.TrimSuffix(q.RawName.String(), ".")
		if len(name) > 253 {
			return "", "OTHER"
		}
		for i := range len(name) {
			c := name[i]
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
				return "", "OTHER"
			}
		}
		return strings.ToLower(name), "OTHER"
	}
	if err != nil {
		return "", "INVALID"
	}
	if q.Type == dnsmessage.TypeAAAA {
		return q.CanonicalName, "AAAA"
	}
	return q.CanonicalName, "A"
}

func (a *Agent) recordDNSRefusal(identity dnsAuditIdentity, tcp bool, q egressdns.Query, parseErr error, reason string) {
	store := a.dnsAuditStore()
	if store == nil || identity.sandboxID == "" {
		return
	}
	name, qtype := dnsAuditQuestion(q, parseErr)
	protocol := "udp"
	if tcp {
		protocol = "tcp"
	}
	now := a.wallTime()
	if a.egressDNS.audit.record(dnsAuditKey{identity, protocol, name, qtype, reason}, now) {
		store.Loss("suppressed", 1, now)
	}
	if reason == "domain_set_full" {
		store.Loss("domain_set_full", 1, now)
	}
}

func (a *Agent) dnsAuditStore() *egressaudit.Store {
	if a.egressAudit != nil {
		return a.egressAudit.store
	}
	return nil
}

// startDNSAuditLocked starts the single writer with the first listener. The
// caller holds d.mu, so stop cannot race the WaitGroup registration.
func (d *egressDNSRuntime) startDNSAuditLocked(store *egressaudit.Store) {
	if store == nil || d.auditStarted {
		return
	}
	d.auditStarted = true
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		ticker := time.NewTicker(dnsAuditFlushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-d.ctx.Done():
				return // stop drains after the last listener has joined
			case <-ticker.C:
				d.audit.flush(store, "")
			}
		}
	}()
}

func (d *egressDNSRuntime) closeDNSBinding(store *egressaudit.Store, binding *egressDNSBinding) {
	_ = binding.listener.Close()
	d.audit.flush(store, binding.birth)
}

// flush swaps a whole window in O(1) or extracts a single birth. Detaching
// listeners use the same serial writer; there is no pending-record queue.
func (w *dnsAuditWindow) flush(store *egressaudit.Store, birth string) {
	if store == nil {
		return
	}
	w.flushMu.Lock()
	defer w.flushMu.Unlock()
	put := dnsAuditWriter{store: store}
	w.mu.Lock()
	if birth != "" {
		batch := w.births[birth]
		if batch != nil {
			delete(w.births, birth)
			w.draining = len(batch.keys) + 1
			w.used -= w.draining
		}
		w.mu.Unlock()
		if batch != nil {
			put.birth(batch)
		}
	} else {
		batches := w.births
		w.births, w.used, w.draining = nil, 0, w.used
		w.mu.Unlock()
		for _, batch := range batches {
			put.birth(batch)
		}
	}
	w.mu.Lock()
	w.draining = 0
	w.mu.Unlock()
	if put.lost > 0 {
		store.Loss("store", put.lost, put.last)
	}
}

type dnsAuditWriter struct {
	store    *egressaudit.Store
	timedOut bool
	lost     uint64
	last     time.Time
}

func (w *dnsAuditWriter) birth(batch *dnsAuditBirth) {
	for key, bucket := range batch.keys {
		w.bucket(key, *bucket)
	}
	if batch.overflow.count > 0 {
		w.bucket(batch.overflowKey, batch.overflow)
	}
}

func (w *dnsAuditWriter) bucket(k dnsAuditKey, b dnsAuditBucket) {
	if !w.timedOut {
		ctx, cancel := context.WithTimeout(context.Background(), dnsAuditPutTimeout)
		err := w.put(ctx, k, b)
		w.timedOut = err != nil && ctx.Err() != nil
		cancel()
		if err == nil {
			return
		}
	}
	// A timed-out store is backpressure, not a reason to block shutdown for
	// one full timeout per retained key. Retry with the next window instead.
	w.lost += b.count
	if b.last.After(w.last) {
		w.last = b.last
	}
}

func (w *dnsAuditWriter) put(ctx context.Context, k dnsAuditKey, b dnsAuditBucket) error {
	id := k.identity
	rec := egressaudit.Record{
		SandboxID: id.sandboxID, Owner: id.owner, Slot: id.slot, Birth: id.birth, BootID: id.bootID,
		PolicyDigest: id.policyDigest, Generation: id.generation,
		Kind: "dns_refused_window", Class: "dns", Verdict: "deny", RuleID: "dns:refused",
		Packet: nflog.Packet{Family: 4, Protocol: k.protocol, Ports: &nflog.Ports{Destination: 53}},
		DNS:    &egressaudit.DNSObservation{QName: k.qname, QType: k.qtype, Reason: k.reason},
		First:  b.first.UTC(), Last: b.last.UTC(), Count: b.count, Epoch: w.store.Epoch(),
	}
	if k.protocol == "tcp" {
		rec.Packet.ProtocolNumber = 6
	} else {
		rec.Packet.ProtocolNumber = 17
	}
	if !egressaudit.ValidRecord(rec) {
		return errors.New("invalid DNS audit record")
	}
	_, err := w.store.Put(ctx, rec)
	return err
}
