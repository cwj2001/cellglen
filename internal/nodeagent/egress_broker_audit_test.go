package nodeagent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/egressaudit"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type auditClosingListener struct {
	closeFn func()
}

func (l auditClosingListener) Addr() netip.AddrPort { return netip.AddrPort{} }
func (l auditClosingListener) DropConnections()     {}
func (l auditClosingListener) Close() error         { l.closeFn(); return nil }

func TestBrokerAuditStallOverflowAndSealedShutdown(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	synctest.Test(t, func(t *testing.T) {
		store, err := egressaudit.Open(dir)
		mustOK(t, err)
		closed := false
		defer func() {
			if !closed {
				_ = store.Close()
			}
		}()
		r := &egressAuditRuntime{
			store:     store,
			collector: egressaudit.NewCollector(t.Context(), store, "node-a", nil),
		}
		broker, err := egressbroker.NewBroker(egressbroker.Config{}, egressbroker.Options{AllowEmptyRoutes: true})
		mustOK(t, err)
		bctx, cancel := context.WithCancel(t.Context())
		b := &egressBrokerRuntime{ctx: bctx, cancel: cancel, broker: broker, listeners: make(map[string]*egressBrokerBinding)}
		a := &Agent{cfg: Config{ID: "node-a"}, egressAudit: r, egressBroker: b}
		ev := egressbroker.AuditEvent{
			AuditIdentity: egressbroker.AuditIdentity{
				Slot: 7, Birth: "stalled-birth", ReceiptGen: 2,
				BootID: "boot-a", PolicyDigest: strings.Repeat("a", 64),
			},
			SandboxID: "sandbox-a", RuleID: "broker:denied", Verdict: "deny", Reason: "unauthorized",
		}
		writing := make(chan struct{})
		releasePut := make(chan struct{})
		finishPut := sync.OnceFunc(func() { close(releasePut) })
		defer finishPut()
		writes := 0
		r.startBrokerAudit(func(context.Context, egressaudit.Record) (int64, error) {
			writes++
			if writes == 1 {
				close(writing)
				// Model a SQLite call already inside the driver: canceling its
				// context cannot let shutdown close the store under it.
				<-releasePut
			}
			return 0, errors.New("audit write failed")
		})
		a.recordBrokerAuditEvent(ev)
		<-writing
		for range 4095 {
			a.recordBrokerAuditEvent(ev)
		}

		closing, releaseListener := make(chan struct{}), make(chan struct{})
		finishListener := sync.OnceFunc(func() { close(releaseListener) })
		defer finishListener()
		b.listeners[ev.AuditIdentity.Birth] = &egressBrokerBinding{
			listener: auditClosingListener{closeFn: func() {
				a.recordBrokerAuditEvent(ev) // last handshake completes while closing
				close(closing)
				<-releaseListener
			}},
		}
		stopped := make(chan struct{})
		go func() { a.stopEgressAudit(); close(stopped) }()
		<-closing
		a.recordBrokerAuditEvent(ev) // listener's final event should have filled the queue
		if got := store.Snapshot(); got.Queue != 1 || got.Store != 0 {
			t.Fatalf("loss while writer is stalled: queue=%d store=%d, want 1 and 0", got.Queue, got.Store)
		}

		finishListener()
		synctest.Wait()
		time.Sleep(2*time.Second + time.Nanosecond)
		synctest.Wait()
		select {
		case <-stopped:
			t.Fatal("shutdown returned before an in-flight store write finished")
		default:
		}
		if !store.Snapshot().PersistenceAvailable {
			t.Fatal("store was closed underneath the writer")
		}
		a.recordBrokerAuditEvent(ev) // sealed queue does not accept or account late producers
		finishPut()
		<-stopped
		closed = true
		if writes != 1 {
			t.Fatalf("shutdown attempted %d writes; want only the one in flight at the drain deadline", writes)
		}
	})

	// Shutdown must checkpoint all known loss, including unflushed records,
	// after the broker writer has joined and before closing the database.
	reopened, err := egressaudit.Open(dir)
	mustOK(t, err)
	defer reopened.Close()
	if got := reopened.Snapshot(); got.Queue != 4097 || got.Store != 1 {
		t.Fatalf("persisted losses: queue=%d store=%d, want 4097 and 1", got.Queue, got.Store)
	}
}

func TestBrokerConcurrentAttachKeepsNewerReceipt(t *testing.T) {
	f := newBrokerCARenewalFixture(t)
	old := domainTestReceipt("overlap", f.guest.Egress.Digest)
	next := old
	next.Generation, next.EgressGeneration = 2, 1
	next.PlanDigest = strings.Repeat("c", 64)
	// Publish the older listener between the newer attach's initial lookup
	// and its map insertion. The surviving listener must renew at generation 2.
	listen := f.runtime.listen
	first := true
	f.runtime.listen = func(slot, max int, cfg *tls.Config, handler http.Handler) (slotBrokerListener, error) {
		if first {
			first = false
			mustOK(t, f.agent.attachEgressBroker(t.Context(), f.guest.ID, slot, old))
		}
		return listen(slot, max, cfg, handler)
	}
	f.attach(t, next)
	f.timer(t, 0).tick <- f.clock()
	f.checkPush(t, next).reply <- nil
}

func TestBrokerAuditKeepsAuthorizationIdentityAcrossPublicationAndHandshakeDenials(t *testing.T) {
	f := newBrokerCARenewalFixture(t)
	a := f.agent
	const slot = 7
	receipt := domainTestReceipt("audit-birth", f.guest.Egress.Digest)
	init, err := a.BrokerInitFor(f.guest.ID, f.guest.Egress.CredentialRoutes)
	mustOK(t, err)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(init.CAPEM)) {
		t.Fatal("invalid guest CA")
	}
	denyHandshake := func(addr netip.AddrPort) error {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		dialer := tls.Dialer{NetDialer: &net.Dialer{}, Config: &tls.Config{
			ServerName: brokerCARenewalTestHost, RootCAs: roots, MinVersion: tls.VersionTLS12, Time: f.clock,
		}}
		conn, err := dialer.DialContext(ctx, "tcp", addr.String())
		if err == nil {
			_ = conn.Close()
			return errors.New("unbound TLS handshake succeeded")
		}
		if ctx.Err() != nil {
			return fmt.Errorf("TLS handshake did not fail promptly: %w", ctx.Err())
		}
		return nil
	}
	// Start a handshake before either the listener or the applied receipt has
	// been published. Its denial must still have the listener's exact identity.
	var addr netip.AddrPort
	f.runtime.listen = func(slot, maxInFlight int, tlsCfg *tls.Config, h http.Handler) (slotBrokerListener, error) {
		listener, err := loopbackBrokerListen(slot, maxInFlight, tlsCfg, h)
		if err != nil {
			return nil, err
		}
		addr = listener.Addr()
		if err := denyHandshake(addr); err != nil {
			_ = listener.Close()
			return nil, err
		}
		return listener, nil
	}
	mustOK(t, a.attachEgressBroker(t.Context(), f.guest.ID, slot, receipt))
	mustOK(t, a.BindEgressReceipt(f.guest.ID, slot, receipt))

	published := receipt
	published.Generation = 2
	published.EgressGeneration = 1
	published.PlanDigest = strings.Repeat("c", 64)
	handler := f.runtime.broker.HandlerForSlot(func(ctx context.Context) (egressbroker.AuthGrant, error) {
		grant, err := a.authorizeEgressBroker(ctx, slot, receipt.Birth, true, nil)
		if err != nil {
			return grant, err
		}
		// Publish a new generation after authorization but before the handler
		// completes. Neither completion nor the writer may look up the receipt.
		mustOK(t, a.BindEgressReceipt(f.guest.ID, slot, published))
		mustOK(t, a.attachEgressBroker(ctx, f.guest.ID, slot, published))
		return grant, nil
	})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.Host = "spoofed.example.test"
	req.TLS = &tls.ConnectionState{HandshakeComplete: true, ServerName: brokerCARenewalTestHost}
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusForbidden {
		t.Fatalf("host spoof got status %d, want 403", resp.Code)
	}

	refused := httptest.NewRecorder()
	req.Method = "bad-method!"
	f.runtime.broker.HandlerForSlot(func(ctx context.Context) (egressbroker.AuthGrant, error) {
		return a.authorizeEgressBroker(ctx, slot, receipt.Birth, true, nil)
	}).ServeHTTP(refused, req)
	if refused.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported method status = %d", refused.Code)
	}

	// The listener remains installed, but the authority is gone. The denial
	// should use generation 2, not the original attachment or a default tuple.
	_, err = a.journal.db.Exec("DELETE FROM authority WHERE key=?", "egressSlot:7")
	mustOK(t, err)
	mustOK(t, denyHandshake(addr))
	a.stopEgressBroker()
	a.egressAudit.stopBrokerAudit()

	page, err := a.egressAudit.store.Query(t.Context(), f.guest.ID, "", 10)
	mustOK(t, err)
	type expected struct {
		receipt firecracker.NetworkReceipt
		reason  string
		status  int
	}
	want := []expected{
		{receipt, "unauthorized", 0},
		{receipt, "host_sni_mismatch", http.StatusForbidden},
		{published, "method_not_allowed", http.StatusMethodNotAllowed},
		{published, "unauthorized", 0},
	}
	if len(page.Records) != len(want) {
		t.Fatalf("persisted %d broker events, want %d: %+v", len(page.Records), len(want), page.Records)
	}
	for i, rec := range page.Records {
		expected := want[i]
		if expected.reason == "method_not_allowed" && (rec.Broker == nil || rec.Broker.Method != "INVALID") {
			t.Fatalf("noncanonical method denial lost its safe label: %+v", rec.Broker)
		}
		if rec.Kind != "broker_request" || rec.Broker == nil || rec.Broker.Reason != expected.reason || rec.Broker.Status != expected.status ||
			rec.SandboxID != f.guest.ID || rec.Slot != slot || rec.Generation != expected.receipt.Generation ||
			rec.Birth != expected.receipt.Birth || rec.BootID != expected.receipt.BootID || rec.PolicyDigest != expected.receipt.PolicyDigest {
			t.Fatalf("event %d has wrong identity or decision: %+v, broker=%+v", i, rec, rec.Broker)
		}
	}
}
