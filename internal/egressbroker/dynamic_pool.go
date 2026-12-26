package egressbroker

import (
	"container/list"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const MaxDynamicPoolEntries = 512

type dynamicPoolKey struct {
	sandboxID, policyDigest string
	generation              uint64
}

type dynamicPoolEntry struct {
	httpClient, h1Client *http.Client
	position             *list.Element
	retired              atomic.Bool
}

func (e *dynamicPoolEntry) closeIdle() {
	e.httpClient.CloseIdleConnections()
	if e.h1Client != e.httpClient {
		e.h1Client.CloseIdleConnections()
	}
}

// A request already holding the old entry can finish a dial after eviction.
func (e *dynamicPoolEntry) release() {
	if e.retired.Load() {
		e.closeIdle()
	}
}

type dynamicPool struct {
	mu      sync.Mutex
	entries map[dynamicPoolKey]*dynamicPoolEntry
	lru     list.List
	dial    dialContextFunc
	roots   *x509.CertPool
}

func (p *dynamicPool) removeLocked(key dynamicPoolKey, e *dynamicPoolEntry) {
	delete(p.entries, key)
	p.lru.Remove(e.position)
	e.retired.Store(true)
	e.closeIdle()
}

// RetireSandbox drops all idle upstream connections belonging to a revoked
// sandbox. Active requests are independently cancelled by their stream grants.
func (b *Broker) RetireSandbox(sandboxID string) {
	if b == nil || sandboxID == "" {
		return
	}
	p := &b.dynamic
	p.mu.Lock()
	defer p.mu.Unlock()
	for key, e := range p.entries {
		if key.sandboxID == sandboxID {
			p.removeLocked(key, e)
		}
	}
}

func (p *dynamicPool) retireAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for key, e := range p.entries {
		p.removeLocked(key, e)
	}
}

// A reused connection bypasses DialContext, so the entire authorization
// identity must agree, not just the hostname or the current slot number.
func (b *Broker) dynamicClientFor(grant AuthGrant) *dynamicPoolEntry {
	p := &b.dynamic
	key := dynamicPoolKey{grant.SandboxID, grant.PolicyDigest, grant.Owner.Generation}
	p.mu.Lock()
	defer p.mu.Unlock()
	if b.closed.Load() || grant.StreamCtx != nil && grant.StreamCtx.Err() != nil {
		return nil
	}
	if e := p.entries[key]; e != nil {
		p.lru.MoveToFront(e.position)
		return e
	}
	if len(p.entries) == MaxDynamicPoolEntries {
		oldest := p.lru.Back().Value.(dynamicPoolKey)
		p.removeLocked(oldest, p.entries[oldest])
	}
	tr := &http.Transport{
		DialContext:           p.dial,
		ForceAttemptHTTP2:     b.cfg.EnableDynamicHTTP2,
		DisableCompression:    true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: time.Duration(b.cfg.UpstreamTimeoutSeconds) * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: p.roots},
	}
	client := &http.Client{Transport: tr, CheckRedirect: refuseRedirect}
	e := &dynamicPoolEntry{httpClient: client, h1Client: client, position: p.lru.PushFront(key)}
	if b.cfg.EnableDynamicHTTP2 && b.cfg.AllowDynamicWebSockets {
		e.h1Client = upgradeClient(tr)
	}
	if p.entries == nil {
		p.entries = make(map[dynamicPoolKey]*dynamicPoolEntry)
	}
	p.entries[key] = e
	return e
}

func upgradeClient(base *http.Transport) *http.Client {
	tr := base.Clone()
	tr.ForceAttemptHTTP2 = false
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP1(true)
	return &http.Client{Transport: tr, CheckRedirect: refuseRedirect}
}
