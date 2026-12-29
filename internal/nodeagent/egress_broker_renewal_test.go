package nodeagent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

const brokerCARenewalTestHost = "renew.example.test"

type brokerCATestPush struct {
	ctx     context.Context
	guest   core.Instance
	slot    int
	receipt firecracker.NetworkReceipt
	body    worker.BrokerInitData
	reply   chan error
}

type brokerCARenewalEngine struct {
	worker.Engine
	pushes chan brokerCATestPush
}

func (e *brokerCARenewalEngine) RefreshBrokerCA(ctx context.Context, guest core.Instance, slot int, receipt firecracker.NetworkReceipt, body worker.BrokerInitData) error {
	push := brokerCATestPush{ctx: ctx, guest: guest, slot: slot, receipt: receipt, body: body, reply: make(chan error, 1)}
	select {
	case e.pushes <- push:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-push.reply:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

type brokerCATestTimer struct {
	delay time.Duration
	tick  chan time.Time
}

func brokerCAEvent[T any](t *testing.T, c <-chan T) T {
	t.Helper()
	select {
	case event := <-c:
		return event
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for broker CA event")
		var zero T
		return zero
	}
}

type brokerCARenewalFixture struct {
	agent   *Agent
	runtime *egressBrokerRuntime
	guest   core.Instance
	clock   func() time.Time
	advance func(time.Time)
	timers  chan brokerCATestTimer
	pushes  chan brokerCATestPush
}

func newBrokerCARenewalFixture(t *testing.T) brokerCARenewalFixture {
	t.Helper()
	h := recoveryHarness(t)
	i, err := h.client.Create(t.Context(), h.request())
	mustOK(t, err)
	a := h.agent
	var nanos atomic.Int64
	advance := func(t time.Time) { nanos.Store(t.UnixNano()) }
	start := time.Now().Truncate(time.Second)
	advance(start)
	clock := func() time.Time { return time.Unix(0, nanos.Load()) }
	a.wallNow.Store(&clock)
	const route = "renew"
	cfg := &egressbroker.Config{Routes: []egressbroker.CredentialRouteConfig{{
		Name: route, Origin: "https://" + brokerCARenewalTestHost, HeaderName: "Authorization",
		HeaderPrefix: "Bearer ", SecretFile: writeBrokerTestSecret(t, t.TempDir(), "credential", "host-only-test-secret"), EnvVar: "RENEW_TOKEN",
	}}}
	i.ExpiresAt = start.Add(120 * 24 * time.Hour)
	i.Egress, err = egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny, CredentialRoutes: []string{route}},
		egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{route}}})
	mustOK(t, err)
	raw, err := json.Marshal(instanceWire(i))
	mustOK(t, err)
	pushes := make(chan brokerCATestPush, 8)
	a.mu.Lock()
	_, err = a.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=? AND kind='instance'", raw, i.ID)
	a.mu.Unlock()
	mustOK(t, err)
	a.stopEgressBroker()
	a.mu.Lock()
	a.cfg.EgressBroker = cfg
	a.engine = &brokerCARenewalEngine{Engine: a.engine, pushes: pushes}
	startErr := a.startEgressBroker(a.lifeCtx, nil)
	a.mu.Unlock()
	mustOK(t, startErr)
	timers := make(chan brokerCATestTimer, 16)
	b := a.egressBroker
	b.listen = loopbackBrokerListen
	b.newCATimer = func(delay time.Duration) (<-chan time.Time, func()) {
		tick := make(chan time.Time, 1)
		timers <- brokerCATestTimer{delay: delay, tick: tick}
		return tick, func() {}
	}
	return brokerCARenewalFixture{agent: a, runtime: b, guest: i, clock: clock, advance: advance, timers: timers, pushes: pushes}
}

func (f brokerCARenewalFixture) timer(t *testing.T, delay time.Duration) brokerCATestTimer {
	t.Helper()
	timer := brokerCAEvent(t, f.timers)
	if timer.delay != delay {
		t.Fatalf("scheduled CA check in %s, want %s", timer.delay, delay)
	}
	return timer
}

func (f brokerCARenewalFixture) attach(t *testing.T, receipt firecracker.NetworkReceipt) {
	t.Helper()
	mustOK(t, f.agent.BindEgressReceipt(f.guest.ID, 1, receipt))
	mustOK(t, f.agent.attachEgressBroker(t.Context(), f.guest.ID, 1, receipt))
}

func parseBrokerRenewalRoot(t *testing.T, certPEM string) *x509.Certificate {
	t.Helper()
	block, rest := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		t.Fatal("expected only a single public certificate in broker CA push")
	}
	root, err := x509.ParseCertificate(block.Bytes)
	mustOK(t, err)
	if !root.IsCA {
		t.Fatal("pushed certificate is not a CA")
	}
	return root
}

func (f brokerCARenewalFixture) checkPush(t *testing.T, receipt firecracker.NetworkReceipt) brokerCATestPush {
	t.Helper()
	push := brokerCAEvent(t, f.pushes)
	if push.guest.ID != f.guest.ID || push.guest.Owner != f.guest.Owner || push.guest.AccessToken != f.guest.AccessToken || push.slot != 1 || push.receipt != receipt {
		t.Fatal("broker CA push used the wrong guest identity, token, slot or receipt")
	}
	if len(push.body.EnvVars) != 1 || !strings.HasPrefix(push.body.EnvVars["RENEW_TOKEN"], "cg_ph_") {
		t.Fatal("CA refresh did not preserve the installed credential placeholder")
	}
	return push
}

func TestBrokerCAAutomaticRenewalRetriesAndContinuesTLS(t *testing.T) {
	f := newBrokerCARenewalFixture(t)
	receipt := domainTestReceipt("birth-renewal", f.guest.Egress.Digest)
	f.attach(t, receipt)
	f.timer(t, 0).tick <- f.clock()
	original := f.checkPush(t, receipt)
	root := parseBrokerRenewalRoot(t, original.body.CAPEM)
	original.reply <- nil

	f.advance(root.NotAfter.Add(-brokerCARenewalMargin - time.Second))
	f.timer(t, brokerCACheckInterval).tick <- f.clock()
	beforeRenewal := f.timer(t, brokerCACheckInterval)
	select {
	case <-f.pushes:
		t.Fatal("refreshed the guest before entering the renewal window")
	default:
	}
	f.advance(root.NotAfter.Add(-brokerCARenewalMargin))
	beforeRenewal.tick <- f.clock()
	failed := f.checkPush(t, receipt)
	newRoot := parseBrokerRenewalRoot(t, failed.body.CAPEM)
	if root.Equal(newRoot) || !root.NotAfter.After(f.clock()) || !newRoot.NotAfter.After(root.NotAfter) ||
		failed.body.EnvVars["RENEW_TOKEN"] != original.body.EnvVars["RENEW_TOKEN"] {
		t.Fatal("automatic renewal did not replace only the certificate before expiry")
	}

	f.runtime.mu.Lock()
	addr := f.runtime.listeners[receipt.Birth].listener.Addr()
	f.runtime.mu.Unlock()
	handshake := func(caPEM string) {
		t.Helper()
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(caPEM)) {
			t.Fatal("invalid guest trust bundle")
		}
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: time.Second}, Config: &tls.Config{
			ServerName: brokerCARenewalTestHost, RootCAs: roots, MinVersion: tls.VersionTLS12, Time: f.clock,
		}}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, "tcp", addr.String())
		mustOK(t, err)
		_ = conn.Close()
	}
	// Until publication, guests still using the original valid trust root
	// can establish new TLS sessions because the CA signing identity is stable.
	handshake(original.body.CAPEM)
	failed.reply <- errors.New("transient guest failure")
	for backoff := brokerCARetryMin; ; backoff = min(backoff*2, brokerCARetryMax) {
		f.timer(t, backoff).tick <- f.clock()
		retried := f.checkPush(t, receipt)
		if retried.body.CAPEM != failed.body.CAPEM {
			t.Fatal("transport retry issued a different CA")
		}
		if backoff == brokerCARetryMax {
			retried.reply <- errors.New("transient guest failure at retry cap")
			f.timer(t, brokerCARetryMax).tick <- f.clock()
			last := f.checkPush(t, receipt)
			if last.body.CAPEM != failed.body.CAPEM {
				t.Fatal("retry at the backoff cap issued a different CA")
			}
			last.reply <- nil
			break
		}
		retried.reply <- errors.New("transient guest failure")
	}
	f.advance(root.NotAfter.Add(time.Second))
	f.timer(t, brokerCACheckInterval).tick <- f.clock()
	handshake(failed.body.CAPEM)
	f.timer(t, brokerCACheckInterval)
}

func TestBrokerCARenewalSkipsUnknownCustody(t *testing.T) {
	f := newBrokerCARenewalFixture(t)
	f.attach(t, domainTestReceipt("fenced-birth", f.guest.Egress.Digest))
	f.agent.fenceCustody(f.guest.ID)
	f.timer(t, 0).tick <- f.clock()
	select {
	case <-f.pushes:
		t.Fatal("published trust to a custody-fenced guest")
	case <-f.timers: // renewal skipped and scheduled its next check
	case <-time.After(2 * time.Second):
		t.Fatal("renewal stalled")
	}
}

func TestBrokerCARenewalSkipsReusedSlotAndCancelsOnRetirementAndShutdown(t *testing.T) {
	f := newBrokerCARenewalFixture(t)
	originalReceipt := domainTestReceipt("birth-old", f.guest.Egress.Digest)
	f.attach(t, originalReceipt)
	f.timer(t, 0).tick <- f.clock()
	original := f.checkPush(t, originalReceipt)
	root := parseBrokerRenewalRoot(t, original.body.CAPEM)
	original.reply <- nil

	oldTick := f.timer(t, brokerCACheckInterval)
	newReceipt := domainTestReceipt("birth-new", f.guest.Egress.Digest)
	mustOK(t, f.agent.BindEgressReceipt(f.guest.ID, 1, newReceipt))
	f.advance(root.NotAfter.Add(-brokerCARenewalMargin))
	oldTick.tick <- f.clock()
	f.timer(t, brokerCACheckInterval)
	select {
	case <-f.pushes:
		t.Fatal("stale listener pushed trust to a reused slot")
	default:
	}

	f.agent.detachEgressBroker(1, originalReceipt.Birth)
	f.attach(t, newReceipt)
	f.timer(t, 0).tick <- f.clock()
	replacement := f.checkPush(t, newReceipt)
	if replacement.body.CAPEM == original.body.CAPEM {
		t.Fatal("replacement session inherited a retired CA")
	}
	f.agent.retireSandboxBrokerSession(f.guest.ID)
	brokerCAEvent(t, replacement.ctx.Done())

	// Reattach the remaining listener with a newly created session, then
	// stop the runtime while its first publication is still blocked.
	f.attach(t, newReceipt)
	f.timer(t, 0).tick <- f.clock()
	inFlight := f.checkPush(t, newReceipt)
	stopped := make(chan struct{})
	go func() {
		f.agent.stopEgressBroker()
		close(stopped)
	}()
	brokerCAEvent(t, inFlight.ctx.Done())
	brokerCAEvent(t, stopped)
	select {
	case <-f.timers:
		t.Fatal("retired renewal loop scheduled more work")
	default:
	}
}
