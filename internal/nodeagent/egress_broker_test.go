package nodeagent

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/net/dns/dnsmessage"
)

type brokerPolicyEngine struct {
	worker.Engine
	jail firecracker.JailConfig
	err  error
}

func (e brokerPolicyEngine) EgressPolicy() (firecracker.JailConfig, []netip.Addr, error) {
	return e.jail, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, e.err
}

func TestEgressBrokerProtectsJailNetworks(t *testing.T) {
	for _, tc := range []struct {
		name, guest, uplink string
	}{
		{"global", "2001:db8:1200::/48", "2001:db8:2100::/112"},
		{"ULA", "fd20:1200::/48", "fd20:2100::/112"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jail := firecracker.JailConfig{
				Slots: 2,
				NetworkIPv6: &firecracker.RoutedIPv6{
					GuestPrefix:  netip.MustParsePrefix(tc.guest),
					UplinkPrefix: netip.MustParsePrefix(tc.uplink),
				},
				ControlCIDRs: []netip.Prefix{netip.MustParsePrefix("10.24.0.0/16")},
				ControlAddresses: []netip.Addr{
					netip.MustParseAddr("::ffff:10.25.1.2"),
					netip.MustParseAddr("fd40:2500::2"),
				},
				Egress: egress.Ceiling{
					Version:   egress.SchemaVersion,
					Mode:      egress.Deny,
					IPv6:      egress.IPv6{Enabled: true},
					Protected: []netip.Prefix{netip.MustParsePrefix("10.26.0.0/16")},
				},
			}
			a := Agent{
				cfg:    Config{ControlPlaneURLs: []string{"https://192.0.2.99", "https://[2001:db8:9999::9]"}},
				engine: brokerPolicyEngine{jail: jail},
			}
			hard, topology, err := a.brokerProtected()
			mustOK(t, err)
			_, gateway, _, _ := jail.SlotIPv6(1)
			sibling, siblingGateway, siblingHost, siblingPeer := jail.SlotIPv6(2)

			// Cover the ULA slot prefixes with the same private exception as
			// a legitimate non-slot upstream. Hard denies must still win.
			allowed := []netip.Prefix{
				netip.MustParsePrefix("fd20::/16"),
				netip.MustParsePrefix("fd40::/16"),
				netip.MustParsePrefix("10.24.0.0/13"),
			}
			for _, ip := range []netip.Addr{
				gateway, sibling, siblingGateway, siblingHost, siblingPeer,
				netip.MustParseAddr("172.30.0.1"), netip.MustParseAddr("10.200.0.5"),
				netip.MustParseAddr("10.24.1.2"), netip.MustParseAddr("10.25.1.2"),
				netip.MustParseAddr("fd40:2500::2"), netip.MustParseAddr("192.0.2.1"),
				netip.MustParseAddr("192.0.2.99"), netip.MustParseAddr("2001:db8:9999::9"),
			} {
				if err := egressbroker.ValidateDestinationIP(ip, hard, topology, true, allowed); !errors.Is(err, egressbroker.ErrSSRFBlocked) {
					t.Errorf("protected destination %s: expected SSRF block, got %v", ip, err)
				}
			}
			for _, upstream := range []string{"fd20:9999::20", "fd40:2500::3", "10.25.1.3", "10.26.1.2"} {
				ip := netip.MustParseAddr(upstream)
				mustOK(t, egressbroker.ValidateDestinationIP(ip, hard, topology, true, allowed))
				if err := egressbroker.ValidateDestinationIP(ip, hard, topology, false, nil); !errors.Is(err, egressbroker.ErrSSRFBlocked) {
					t.Errorf("private upstream %s without exception: expected SSRF block, got %v", ip, err)
				}
			}
		})
	}
}

func TestBrokerControlOriginsProtectEveryAddressAndUnavailableHostname(t *testing.T) {
	broker, err := egressbroker.NewBroker(egressbroker.Config{}, egressbroker.Options{AllowEmptyRoutes: true})
	mustOK(t, err)
	t.Cleanup(broker.Close)
	addresses := map[string][]netip.Addr{
		"controller1.example.test": {netip.MustParseAddr("10.10.1.1"), netip.MustParseAddr("fd00:10::1")},
		"controller2.example.test": {netip.MustParseAddr("10.10.1.2")},
	}
	resolver := egressbroker.IPResolverFunc(func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if answers, ok := addresses[host]; ok {
			return answers, nil
		}
		return nil, &net.DNSError{IsNotFound: true}
	})
	err = protectBrokerControlOrigins(t.Context(), broker, []string{
		"https://controller1.example.test",
		"https://controller2.example.test",
		"https://offline.example.test",
		"https://[::ffff:10.10.1.3]",
	}, resolver)
	mustOK(t, err)

	route := egressbroker.CredentialRouteConfig{
		Name: "business", Origin: "https://business.example.test", Secretless: true,
		AllowPrivateUpstream: true,
	}
	for _, prefix := range []string{"10.10.1.1/32", "fd00:10::1/128", "10.10.1.2/32", "10.10.1.3/32"} {
		route.AllowedPrivateCIDRs = []netip.Prefix{netip.MustParsePrefix(prefix)}
		if err := broker.ReplaceDynamicRoutes([]egressbroker.CredentialRouteConfig{route}); err == nil {
			t.Errorf("accepted private exception to a controller address %s", prefix)
		}
	}
	route.AllowedPrivateCIDRs = []netip.Prefix{netip.MustParsePrefix("10.10.1.4/32")}
	mustOK(t, broker.ReplaceDynamicRoutes([]egressbroker.CredentialRouteConfig{route}))
	route.Origin = "https://offline.example.test"
	if err := broker.ReplaceDynamicRoutes([]egressbroker.CredentialRouteConfig{route}); err == nil {
		t.Fatal("accepted a protected controller hostname with no DNS answer")
	}
}

func TestEgressBrokerStartupRejectsUnavailableJailProtection(t *testing.T) {
	policyErr := errors.New("jail policy unreadable")
	for _, tc := range []struct {
		name    string
		source  brokerPolicyEngine
		wantErr string
	}{
		{"policy", brokerPolicyEngine{err: policyErr}, "load credential broker egress policy"},
		{"topology", brokerPolicyEngine{}, "derive credential broker network topology"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := Agent{engine: tc.source}
			err := a.startEgressBroker(t.Context(), nil)
			t.Cleanup(a.stopEgressBroker)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || (tc.source.err != nil && !errors.Is(err, tc.source.err)) {
				t.Fatalf("expected %s error, got %v", tc.name, err)
			}
			if a.egressBroker != nil {
				t.Fatal("broker installed without a valid jail projection")
			}
		})
	}
}

func newBrokerTestHTTPSUpstream(t *testing.T, dir string, dnsNames []string, handler http.Handler) (*httptest.Server, string, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustOK(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "nodeagent-broker-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	mustOK(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	mustOK(t, err)

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustOK(t, err)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	mustOK(t, err)

	caPath := filepath.Join(dir, "upstream-ca.pem")
	mustOK(t, os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600))

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{srvDER, caDER},
			PrivateKey:  srvKey,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	mustOK(t, err)
	return srv, caPath, u.Port()
}

func loopbackBrokerListen(_ int, maxInFlight int, tlsCfg *tls.Config, handler http.Handler) (slotBrokerListener, error) {
	return egressbroker.ListenSlot(egressbroker.SlotBrokerListenerConfig{
		ListenAddr:  netip.MustParseAddrPort("127.0.0.1:0"),
		PinnedPeer:  netip.MustParseAddr("127.0.0.1"),
		TLSConfig:   tlsCfg,
		Handler:     handler,
		MaxInFlight: maxInFlight,
	})
}

const nodeBrokerFixtureIP = "10.42.130.21"

func useLocalBrokerFixture(t *testing.T) {
	t.Helper()
	origListen, origResolver, origDial := defaultEgressBrokerListen, defaultEgressBrokerResolver, defaultEgressBrokerDial
	defaultEgressBrokerListen = loopbackBrokerListen
	defaultEgressBrokerResolver = egressbroker.IPResolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(nodeBrokerFixtureIP)}, nil
	})
	defaultEgressBrokerDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || host != nodeBrokerFixtureIP {
			return nil, errors.New("unexpected address in test TCP connector")
		}
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
	}
	t.Cleanup(func() {
		defaultEgressBrokerListen, defaultEgressBrokerResolver, defaultEgressBrokerDial = origListen, origResolver, origDial
	})
}

func writeBrokerTestSecret(t *testing.T, dir, name, val string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	mustOK(t, os.WriteFile(p, []byte(val+"\n"), 0o600))
	mustOK(t, os.Chmod(p, 0o600))
	return p
}

func newTransparentGuestClient(t *testing.T, brokerAddr netip.AddrPort, caPEM string) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		t.Fatalf("failed to parse ephemeral broker CA PEM")
	}
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", brokerAddr.String())
			},
		},
	}
}

func buildTestDNSQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	mustOK(t, b.StartQuestions())
	mustOK(t, b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name),
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}))
	raw, err := b.Finish()
	mustOK(t, err)
	return raw
}

type brokerPoolTestConn struct {
	net.Conn
	onClose func()
}

func (c *brokerPoolTestConn) Close() error {
	err := c.Conn.Close()
	c.onClose()
	return err
}

func TestDynamicBrokerPoolRetiredOnRevocation(t *testing.T) {
	for _, action := range []string{"resident-pause", "timerfd-expiry"} {
		t.Run(action, func(t *testing.T) {
			const host = "api.example.com"
			upstream, ca, _ := newBrokerTestHTTPSUpstream(t, t.TempDir(), []string{host}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Api-Key") != rulesSecret {
					t.Error("dynamic credential missing")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			oldResolver, oldDial := defaultEgressBrokerResolver, defaultEgressBrokerDial
			t.Cleanup(func() { defaultEgressBrokerResolver, defaultEgressBrokerDial = oldResolver, oldDial })
			defaultEgressBrokerResolver = egressbroker.IPResolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
			})
			closed := make(chan struct{})
			var dials atomic.Int32
			defaultEgressBrokerDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				conn, err := (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
				if err != nil {
					return nil, err
				}
				if dials.Add(1) == 1 {
					return &brokerPoolTestConn{conn, sync.OnceFunc(func() { close(closed) })}, nil
				}
				return conn, nil
			}

			h, engine := autoPauseHarness(t, 12000, 12001)
			h.cfg.EgressBroker = &egressbroker.Config{DynamicCAFile: ca}
			s := startRemoteSuspensionHarness(t, h, &struct {
				*suspensionStateEngine
				rulesPolicy
			}{engine, rulesPolicy{}}, true)
			a := h.agent
			q := rulesRequest(h)
			if action == "timerfd-expiry" {
				q.TimeoutSeconds = 2
			}
			i, err := s.Create(t.Context(), q)
			mustOK(t, err)
			// Hold the reaper back: only CLOCK_REALTIME may expire the grant.
			setWallTime(a, i.CreatedAt)
			const slot, birth = 1, "pool-birth"
			mustOK(t, a.BindEgressReceipt(i.ID, slot, domainTestReceipt(birth, i.Egress.Digest)))
			authorize := func(ctx context.Context) (egressbroker.AuthGrant, error) {
				return a.authorizeEgressBroker(ctx, slot, birth, true, nil)
			}
			handler := a.egressBroker.broker.HandlerForSlot(authorize)
			for range 2 {
				r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				r.Host = host
				r.TLS = &tls.ConnectionState{HandshakeComplete: true, ServerName: host}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				if w.Code != http.StatusNoContent {
					t.Fatalf("broker request: %d", w.Code)
				}
			}
			if dials.Load() != 1 {
				t.Fatal("upstream connection was not reused")
			}
			select {
			case <-closed:
				t.Fatal("normal request completion retired the pool")
			default:
			}

			if action == "resident-pause" {
				// No active stream remains to close the pool via the timer waiter.
				_, err := a.Suspend(t.Context(), i.ID, "resident", "pool-pause")
				mustOK(t, err)
			} else {
				// Keep a live registration but no request on the upstream socket.
				grant, err := authorize(t.Context())
				mustOK(t, err)
				defer grant.Finish()
				defer egressbroker.ClearDynamicRoutes(grant.DynamicRoutes)
				select {
				case <-grant.StreamCtx.Done():
					if context.Cause(grant.StreamCtx) != errDataStreamExpired {
						t.Fatalf("unexpected stream termination: %v", context.Cause(grant.StreamCtx))
					}
				case <-time.After(5 * time.Second):
					t.Fatal("lease timer did not fire")
				}
			}
			select {
			case <-closed:
			case <-time.After(time.Second):
				t.Fatal("idle upstream socket survived revocation")
			}
		})
	}
}

func TestTransparentEgressBrokerLifecycleSyntheticDNSAuditAndFence(t *testing.T) {
	dir := t.TempDir()
	const openaiSecret = "test-example-node-alpha-aaaa"
	const githubSecret = "test-example-node-beta-bbbb"
	openaiSecretPath := writeBrokerTestSecret(t, dir, "openai.secret", openaiSecret)
	githubSecretPath := writeBrokerTestSecret(t, dir, "github.secret", githubSecret)

	upstreamCancelled := make(chan struct{}, 8)
	var upstreamAuth atomic.Value
	upstream, caPath, upPort := newBrokerTestHTTPSUpstream(t, dir, []string{"api.openai.test", "api.github.test"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/echo":
			upstreamAuth.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"host": r.Host,
				"auth": r.Header.Get("Authorization"),
				"key":  r.Header.Get("X-Api-Key"),
			})
		case "/v1/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: live-chunk-1\n\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
			select {
			case upstreamCancelled <- struct{}{}:
			default:
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	_ = upstream

	openaiOrigin := fmt.Sprintf("https://api.openai.test:%s", upPort)
	githubOrigin := fmt.Sprintf("https://api.github.test:%s", upPort)

	brokerCfg := &egressbroker.Config{
		Routes: []egressbroker.CredentialRouteConfig{
			{
				Name:                 "openai",
				Origin:               openaiOrigin,
				HeaderName:           "Authorization",
				HeaderPrefix:         "Bearer ",
				SecretFile:           openaiSecretPath,
				EnvVar:               "OPENAI_API_KEY",
				CAFile:               caPath,
				AllowPrivateUpstream: true,
				AllowedPrivateCIDRs:  []netip.Prefix{netip.MustParsePrefix(nodeBrokerFixtureIP + "/32")},
			},
			{
				Name:                 "github",
				Origin:               githubOrigin,
				HeaderName:           "X-Api-Key",
				SecretFile:           githubSecretPath,
				EnvVar:               "GITHUB_TOKEN",
				CAFile:               caPath,
				AllowPrivateUpstream: true,
				AllowedPrivateCIDRs:  []netip.Prefix{netip.MustParsePrefix(nodeBrokerFixtureIP + "/32")},
			},
		},
	}

	useLocalBrokerFixture(t)

	h := recoveryHarness(t)
	ctx := context.Background()

	model := &suspensionStateEngine{
		stateEngine: h.engine,
		paused:      make(map[string]bool),
		freeze:      make(map[string]string),
		pauseACK:    make(map[string]bool),
		completed:   make(map[string]worker.SuspensionIntent),
	}
	model.mu.Lock()
	model.version = "0.11.0"
	model.mu.Unlock()

	engine := &domainLifecycleEngine{
		suspensionStateEngine: model,
		ceiling: egress.Ceiling{
			Version:          egress.SchemaVersion,
			Mode:             egress.Deny,
			CredentialRoutes: []string{"github", "openai"},
		},
		helper: filepath.Join(t.TempDir(), "unused-helper"),
		slots:  make(map[string]int),
		births: make(map[string]string),
	}

	h.agent.mu.Lock()
	h.agent.cfg.EgressBroker = brokerCfg
	h.agent.stopEgressBroker()
	mustOK(t, h.agent.startEgressBroker(h.agent.lifeCtx, nil))
	h.agent.engine = engine
	mustOK(t, h.agent.loadEgressCustody(ctx))
	h.agent.mu.Unlock()

	mustOK(t, engine.SetEgressAuditObserver(func(c context.Context, helper, id string, slot int, receipt firecracker.NetworkReceipt) error {
		if err := h.agent.BindEgressReceipt(id, slot, receipt); err != nil {
			return err
		}
		return h.agent.attachEgressBroker(c, id, slot, receipt)
	}, h.agent.DetachEgressAudit))

	brokerAddrFor := func(id string) netip.AddrPort {
		t.Helper()
		engine.mu.Lock()
		birth := engine.births[id]
		engine.mu.Unlock()
		h.agent.egressBroker.mu.Lock()
		binding := h.agent.egressBroker.listeners[birth]
		h.agent.egressBroker.mu.Unlock()
		if binding == nil {
			t.Fatalf("no broker listener attached for %s (birth=%q)", id, birth)
		}
		return binding.listener.Addr()
	}

	// 1. Non-broker sandbox attaches ZERO broker listeners.
	plainInst, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	h.agent.egressBroker.mu.Lock()
	plainCount := len(h.agent.egressBroker.listeners)
	h.agent.egressBroker.mu.Unlock()
	if plainCount != 0 {
		t.Fatalf("non-broker sandbox attached %d broker listeners", plainCount)
	}
	mustOK(t, h.client.Remove(ctx, plainInst.ID))

	// 2. Unlisted/unconfigured credential route is refused BEFORE execution.
	badReq := h.request()
	badReq.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"anthropic"}}}
	if _, err := h.client.Create(ctx, badReq); !NotAccepted(err) {
		t.Fatalf("expected pre-acceptance refusal for unconfigured route, got %v", err)
	}

	// 3. Broker-enabled sandbox:
	//    - BrokerInitFor supplies ephemeral CA + auto-generated cg_ph_ placeholder env var
	//    - Placeholder & CA PEM NEVER leak into SQLite bindings table
	//    - Transparent HTTPS to granted SNI (api.openai.test:<port>) injects real secret
	//    - Ungranted SNI (api.github.test:<port>) aborts at TLS handshake before minting cert!
	req := h.request()
	req.TimeoutSeconds = 60
	req.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"openai"}}}
	inst, err := h.client.Create(ctx, req)
	mustOK(t, err)
	addr := brokerAddrFor(inst.ID)

	initData, err := h.agent.BrokerInitFor(inst.ID, inst.Egress.CredentialRoutes)
	mustOK(t, err)
	openaiPlaceholder := initData.EnvVars["OPENAI_API_KEY"]
	if initData.CAPEM == "" || !strings.HasPrefix(openaiPlaceholder, "cg_ph_") {
		t.Fatalf("unexpected BrokerInitFor data: caLen=%d env=%+v", len(initData.CAPEM), initData.EnvVars)
	}

	// Verify SQLite bindings NEVER store placeholder or CA PEM.
	var bindingRaw []byte
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", inst.ID).Scan(&bindingRaw))
	for _, forbidden := range []string{openaiSecret, openaiPlaceholder, "BEGIN CERTIFICATE", openaiSecretPath} {
		if strings.Contains(string(bindingRaw), forbidden) {
			t.Fatalf("bindings table leaked %q: %s", forbidden, bindingRaw)
		}
	}

	// Verify synthetic DNS through handleEgressDNSQuery for credential-only sandbox!
	engine.mu.Lock()
	slot := engine.slots[inst.ID]
	birth := engine.births[inst.ID]
	engine.mu.Unlock()

	aReply, err := h.agent.handleEgressDNSQuery(ctx, slot, birth, engine.helper, buildTestDNSQuery(t, 0x7001, "api.openai.test.", dnsmessage.TypeA), false)
	mustOK(t, err)
	var aMsg dnsmessage.Message
	mustOK(t, aMsg.Unpack(aReply))
	if aMsg.Header.RCode != dnsmessage.RCodeSuccess || len(aMsg.Answers) != 1 || netip.AddrFrom4(aMsg.Answers[0].Body.(*dnsmessage.AResource).A) != netip.MustParseAddr("172.30.0.1") {
		t.Fatalf("synthetic DNS A for granted route failed: %+v", aMsg)
	}

	aaaaReply, err := h.agent.handleEgressDNSQuery(ctx, slot, birth, engine.helper, buildTestDNSQuery(t, 0x7002, "api.openai.test.", dnsmessage.TypeAAAA), false)
	mustOK(t, err)
	var aaaaMsg dnsmessage.Message
	mustOK(t, aaaaMsg.Unpack(aaaaReply))
	if aaaaMsg.Header.RCode != dnsmessage.RCodeSuccess || len(aaaaMsg.Answers) != 0 {
		t.Fatalf("synthetic DNS AAAA expected NOERROR NODATA, got %+v", aaaaMsg)
	}

	deniedDNSReply, err := h.agent.handleEgressDNSQuery(ctx, slot, birth, engine.helper, buildTestDNSQuery(t, 0x7003, "api.github.test.", dnsmessage.TypeA), false)
	mustOK(t, err)
	var deniedDNSMsg dnsmessage.Message
	mustOK(t, deniedDNSMsg.Unpack(deniedDNSReply))
	if deniedDNSMsg.Header.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("ungranted domain in credential-only sandbox expected REFUSED, got %v", deniedDNSMsg.Header.RCode)
	}

	client := newTransparentGuestClient(t, addr, initData.CAPEM)
	callEcho := func(origin, headerName, headerVal string) (int, map[string]string, error) {
		t.Helper()
		httpReq, err := http.NewRequest(http.MethodGet, origin+"/v1/echo", nil)
		mustOK(t, err)
		if headerName != "" {
			httpReq.Header.Set(headerName, headerVal)
		}
		resp, err := client.Do(httpReq)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		var payload map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&payload)
		return resp.StatusCode, payload, nil
	}

	checkEcho := func() {
		t.Helper()
		upstreamAuth.Store("")
		status, payload, err := callEcho(openaiOrigin, "Authorization", "Bearer "+openaiPlaceholder)
		mustOK(t, err)
		if status != http.StatusOK || upstreamAuth.Load() != "Bearer "+openaiSecret {
			t.Fatalf("transparent broker failed to inject upstream authorization: status=%d", status)
		}
		if auth := payload["auth"]; auth != "Bearer "+openaiSecret && auth != "Bearer [REDACTED]" {
			t.Fatal("unexpected guest authorization echo")
		}
	}
	checkEcho()
	// Wrong placeholder rejected with 403.
	if status, _, err := callEcho(openaiOrigin, "Authorization", "Bearer wrong-guest-token"); err != nil || status != http.StatusForbidden {
		t.Fatalf("wrong placeholder expected 403, got status=%d err=%v", status, err)
	}
	// Ungranted SNI ("api.github.test") MUST fail at TLS handshake before any HTTP layer!
	if _, _, err := callEcho(githubOrigin, "X-Api-Key", "anything"); err == nil {
		t.Fatal("ungranted SNI unexpectedly completed TLS handshake")
	}

	// 4. Cross-route placeholder exfiltration guard on dual-route sandbox!
	dualReq := h.request()
	dualReq.TimeoutSeconds = 60
	dualReq.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"openai", "github"}}}
	dualInst, err := h.client.Create(ctx, dualReq)
	mustOK(t, err)
	dualInit, err := h.agent.BrokerInitFor(dualInst.ID, dualInst.Egress.CredentialRoutes)
	mustOK(t, err)
	dualClient := newTransparentGuestClient(t, brokerAddrFor(dualInst.ID), dualInit.CAPEM)
	exfilReq, err := http.NewRequest(http.MethodGet, openaiOrigin+"/v1/echo", nil)
	mustOK(t, err)
	exfilReq.Header.Set("Authorization", "Bearer "+dualInit.EnvVars["OPENAI_API_KEY"])
	exfilReq.Header.Set("X-Smuggle", dualInit.EnvVars["GITHUB_TOKEN"])
	exfilResp, err := dualClient.Do(exfilReq)
	mustOK(t, err)
	exfilResp.Body.Close()
	if exfilResp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-route placeholder exfiltration expected 403, got %d", exfilResp.StatusCode)
	}
	mustOK(t, h.client.Remove(ctx, dualInst.ID))

	// 5. Resident suspension: aborts active broker stream immediately AND rejects requests while paused, then works after resume!
	openStream := func(c *http.Client) (*http.Response, *bufio.Reader) {
		t.Helper()
		streamReq, err := http.NewRequest(http.MethodGet, openaiOrigin+"/v1/stream", nil)
		mustOK(t, err)
		streamReq.Header.Set("Authorization", "Bearer "+openaiPlaceholder)
		streamClient := &http.Client{Transport: c.Transport}
		resp, err := streamClient.Do(streamReq)
		mustOK(t, err)
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			t.Fatalf("stream open failed with %d", resp.StatusCode)
		}
		br := bufio.NewReader(resp.Body)
		line, err := br.ReadString('\n')
		if err != nil || strings.TrimSpace(line) != "data: live-chunk-1" {
			resp.Body.Close()
			t.Fatalf("stream chunk 1 failed: line=%q err=%v", line, err)
		}
		return resp, br
	}

	pauseResp, pauseReader := openStream(client)
	defer pauseResp.Body.Close()
	_, err = h.agent.Suspend(ctx, inst.ID, "resident", "broker-pause-1")
	mustOK(t, err)
	if _, readErr := io.ReadAll(pauseReader); readErr == nil {
		t.Fatal("active broker stream was not aborted on resident pause")
	}
	// While paused, either TLS handshake aborts or HTTP returns 403.
	if status, _, callErr := callEcho(openaiOrigin, "Authorization", "Bearer "+openaiPlaceholder); callErr == nil && status != http.StatusForbidden {
		t.Fatalf("paused sandbox must refuse broker request, got status=%d", status)
	}
	_, err = h.agent.Resume(ctx, inst.ID, "broker-resume-1")
	mustOK(t, err)
	checkEcho()

	// 6. Execution generation change in journal immediately cuts off broker access!
	h.agent.mu.Lock()
	var origPayload []byte
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", inst.ID).Scan(&origPayload))
	var bumped instanceDTO
	mustOK(t, json.Unmarshal(origPayload, &bumped))
	bumped.Owner.Generation = 2
	bumpedRaw, _ := json.Marshal(bumped)
	_, err = h.agent.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=?", bumpedRaw, inst.ID)
	mustOK(t, err)
	h.agent.mu.Unlock()
	if status, _, callErr := callEcho(openaiOrigin, "Authorization", "Bearer "+openaiPlaceholder); callErr == nil && status != http.StatusForbidden {
		t.Fatalf("generation mismatch expected refusal, got status=%d", status)
	}
	h.agent.mu.Lock()
	_, err = h.agent.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=?", origPayload, inst.ID)
	mustOK(t, err)
	h.agent.mu.Unlock()

	// 7. Active broker stream aborts immediately on deletion!
	delResp, delReader := openStream(client)
	defer delResp.Body.Close()
	mustOK(t, h.client.Remove(ctx, inst.ID))
	if _, readErr := io.ReadAll(delReader); readErr == nil {
		t.Fatal("active broker stream was not aborted on deletion")
	}

	// 8. Active broker stream aborts via A1 timerfd on lease expiry!
	expReq := h.request()
	expReq.TimeoutSeconds = 1
	expReq.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"openai"}}}
	expInst, err := h.client.Create(ctx, expReq)
	mustOK(t, err)
	expInit, err := h.agent.BrokerInitFor(expInst.ID, expInst.Egress.CredentialRoutes)
	mustOK(t, err)
	expClient := newTransparentGuestClient(t, brokerAddrFor(expInst.ID), expInit.CAPEM)
	expStreamReq, err := http.NewRequest(http.MethodGet, openaiOrigin+"/v1/stream", nil)
	mustOK(t, err)
	expStreamReq.Header.Set("Authorization", "Bearer "+expInit.EnvVars["OPENAI_API_KEY"])
	expResp, err := (&http.Client{Transport: expClient.Transport}).Do(expStreamReq)
	mustOK(t, err)
	defer expResp.Body.Close()
	br := bufio.NewReader(expResp.Body)
	if line, rerr := br.ReadString('\n'); rerr != nil || strings.TrimSpace(line) != "data: live-chunk-1" {
		t.Fatalf("expiry stream open failed: line=%q err=%v", line, rerr)
	}
	if _, readErr := io.ReadAll(br); readErr == nil {
		t.Fatal("active broker stream was not aborted on lease expiry")
	}
	mustOK(t, h.client.Remove(ctx, expInst.ID))

	// 9. Integrity fence immediately aborts active broker stream and retires listener!
	fenceReq := h.request()
	fenceReq.TimeoutSeconds = 60
	fenceReq.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"openai"}}}
	fenceInst, err := h.client.Create(ctx, fenceReq)
	mustOK(t, err)
	fenceInit, err := h.agent.BrokerInitFor(fenceInst.ID, fenceInst.Egress.CredentialRoutes)
	mustOK(t, err)
	fenceClient := newTransparentGuestClient(t, brokerAddrFor(fenceInst.ID), fenceInit.CAPEM)
	fenceStreamReq, err := http.NewRequest(http.MethodGet, openaiOrigin+"/v1/stream", nil)
	mustOK(t, err)
	fenceStreamReq.Header.Set("Authorization", "Bearer "+fenceInit.EnvVars["OPENAI_API_KEY"])
	fenceResp, err := (&http.Client{Transport: fenceClient.Transport}).Do(fenceStreamReq)
	mustOK(t, err)
	defer fenceResp.Body.Close()
	fbr := bufio.NewReader(fenceResp.Body)
	if line, rerr := fbr.ReadString('\n'); rerr != nil || strings.TrimSpace(line) != "data: live-chunk-1" {
		t.Fatalf("fence stream open failed: line=%q err=%v", line, rerr)
	}
	h.agent.mu.Lock()
	mustOK(t, h.agent.fenceEgressIntegrityLocked(fenceInst.ID))
	h.agent.mu.Unlock()
	if _, readErr := io.ReadAll(fbr); readErr == nil {
		t.Fatal("active broker stream was not aborted on egress integrity fence")
	}
	mustOK(t, h.client.Remove(ctx, fenceInst.ID))

	// 10. Broker audit events are persisted in EgressAudit store and NEVER contain
	//     secrets, placeholders, or secretFile paths!
	auditPage, err := h.agent.EgressAudit(ctx, EgressAuditQuery{SandboxID: inst.ID, Limit: 50})
	mustOK(t, err)
	foundBrokerRecord := false
	for _, rec := range auditPage.Page.Records {
		if rec.Kind == "broker_request" && rec.Broker != nil && rec.Broker.Host == "api.openai.test" {
			foundBrokerRecord = true
			break
		}
	}
	if !foundBrokerRecord {
		t.Fatalf("expected broker_request record in EgressAudit store, got %+v", auditPage.Page.Records)
	}
	storeBytes, _ := json.Marshal(auditPage)
	for _, secret := range []string{openaiSecret, githubSecret, openaiSecretPath, githubSecretPath, openaiPlaceholder, "wrong-guest-token"} {
		if strings.Contains(string(storeBytes), secret) {
			t.Fatalf("nodeagent broker audit leaked %q", secret)
		}
	}
}

func TestEgressBrokerForkRestoreNoImplicitInheritanceAndExplicitRegrant(t *testing.T) {
	dir := t.TempDir()
	const openaiSecret = "test-example-fork-alpha-aaaa"
	const githubSecret = "test-example-fork-beta-bbbb"
	openaiSecretPath := writeBrokerTestSecret(t, dir, "openai.secret", openaiSecret)
	githubSecretPath := writeBrokerTestSecret(t, dir, "github.secret", githubSecret)

	_, caPath, upPort := newBrokerTestHTTPSUpstream(t, dir, []string{"api.openai.test", "api.github.test"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"auth": r.Header.Get("Authorization"),
			"key":  r.Header.Get("X-Api-Key"),
		})
	}))

	brokerCfg := &egressbroker.Config{
		Routes: []egressbroker.CredentialRouteConfig{
			{
				Name:                 "openai",
				Origin:               fmt.Sprintf("https://api.openai.test:%s", upPort),
				HeaderName:           "Authorization",
				HeaderPrefix:         "Bearer ",
				SecretFile:           openaiSecretPath,
				EnvVar:               "OPENAI_API_KEY",
				CAFile:               caPath,
				AllowPrivateUpstream: true,
				AllowedPrivateCIDRs:  []netip.Prefix{netip.MustParsePrefix(nodeBrokerFixtureIP + "/32")},
			},
			{
				Name:                 "github",
				Origin:               fmt.Sprintf("https://api.github.test:%s", upPort),
				HeaderName:           "X-Api-Key",
				SecretFile:           githubSecretPath,
				EnvVar:               "GITHUB_TOKEN",
				CAFile:               caPath,
				AllowPrivateUpstream: true,
				AllowedPrivateCIDRs:  []netip.Prefix{netip.MustParsePrefix(nodeBrokerFixtureIP + "/32")},
			},
		},
	}

	useLocalBrokerFixture(t)

	store := checkpointS3(t)
	sourceH, _ := checkpointHarness(t, store, "source-broker")
	targetH, _ := checkpointHarness(t, store, "target-broker")
	ctx := context.Background()

	for _, nodeH := range []*harness{sourceH, targetH} {
		nodeH.agent.mu.Lock()
		nodeH.agent.cfg.EgressBroker = brokerCfg
		nodeH.agent.stopEgressBroker()
		mustOK(t, nodeH.agent.startEgressBroker(nodeH.agent.lifeCtx, nil))
		mustOK(t, nodeH.agent.loadEgressCustody(ctx))
		nodeH.agent.mu.Unlock()
	}

	// 1. Create parent sandbox on source node with credentialRoutes: ["openai"].
	parentReq := sourceH.request()
	parentReq.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"openai"}}}
	parent, err := sourceH.client.Create(ctx, parentReq)
	mustOK(t, err)
	if !slices.Equal(parent.Egress.CredentialRoutes, []string{"openai"}) {
		t.Fatalf("parent missing credentialRoutes: %+v", parent.Egress)
	}

	checkGrant := func(c egress.Captured, name, origin string) {
		t.Helper()
		want := []egress.CredentialRouteGrant{{Name: name, Origin: origin}}
		if !slices.Equal(c.CredentialRouteGrants, want) {
			t.Fatalf("grant did not bind the requested local origin: %+v", c.CredentialRouteGrants)
		}
	}
	checkGrant(parent.Egress, "openai", brokerCfg.Routes[0].Origin)

	// 2. Capture snapshot -> ZERO secrets, ZERO secretFile paths, ZERO parent credentialRoutes!
	snap, err := sourceH.client.Capture(ctx, parent.ID, "broker-snap-1")
	mustOK(t, err)
	if len(snap.Egress.CredentialRoutes) != 0 || snap.Egress.HasCredentialRoutes() || len(snap.Egress.CredentialRouteGrants) != 0 {
		t.Fatalf("snapshot retained parent credentialRoutes: %+v", snap.Egress)
	}
	var forkRaw []byte
	mustOK(t, sourceH.agent.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", snap.ID).Scan(&forkRaw))
	for _, forbidden := range []string{openaiSecret, githubSecret, openaiSecretPath, githubSecretPath, `"credentialRoutes"`} {
		if strings.Contains(string(forkRaw), forbidden) {
			t.Fatalf("fork record leaked %q: %s", forbidden, forkRaw)
		}
	}

	// 3. Local restore WITHOUT explicit grant MUST NOT inherit parent "openai"!
	localDefaultReq := sourceH.request()
	localDefaultReq.OperationID = "local-restore-default"
	localFork, err := sourceH.client.RestoreSandbox(ctx, snap.ID, localDefaultReq)
	mustOK(t, err)
	if len(localFork.Egress.CredentialRoutes) != 0 || localFork.Egress.HasCredentialRoutes() {
		t.Fatalf("local fork implicitly inherited parent credentialRoutes: %+v", localFork.Egress)
	}
	mustOK(t, sourceH.client.Remove(ctx, localFork.ID))

	// 4. Local restore WITH explicit new grant ["github"] grants ONLY "github"!
	localRegrantReq := sourceH.request()
	localRegrantReq.OperationID = "local-restore-regrant"
	localRegrantReq.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"github"}}}
	regrantedFork, err := sourceH.client.RestoreSandbox(ctx, snap.ID, localRegrantReq)
	mustOK(t, err)
	if !slices.Equal(regrantedFork.Egress.CredentialRoutes, []string{"github"}) {
		t.Fatalf("explicitly regranted local fork got unexpected routes: %+v", regrantedFork.Egress.CredentialRoutes)
	}
	checkGrant(regrantedFork.Egress, "github", brokerCfg.Routes[1].Origin)
	mustOK(t, sourceH.client.Remove(ctx, regrantedFork.ID))

	// 5. Local restore with unauthorized route fails closed before execution!
	localBadReq := sourceH.request()
	localBadReq.OperationID = "local-restore-bad"
	localBadReq.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"forbidden"}}}
	if _, err := sourceH.client.RestoreSandbox(ctx, snap.ID, localBadReq); !NotAccepted(err) {
		t.Fatalf("unauthorized local restore route was not refused: %v", err)
	}

	// 6. Publish shared checkpoint -> ZERO secrets/paths/parent credentialRoutes in S3!
	receipt, err := sourceH.client.PublishCheckpoint(ctx, snap.ID, "broker-publish-1")
	mustOK(t, err)
	store.mu.Lock()
	for key, data := range store.objects {
		for _, forbidden := range []string{openaiSecret, githubSecret, openaiSecretPath, githubSecretPath} {
			if strings.Contains(string(data), forbidden) {
				store.mu.Unlock()
				t.Fatalf("published checkpoint object %s leaked secret/path %q", key, forbidden)
			}
		}
		if !strings.Contains(key, "/archives/") && strings.Contains(string(data), `"credentialRoutes"`) {
			store.mu.Unlock()
			t.Fatalf("published checkpoint metadata/spec %s retained parent credentialRoutes: %s", key, data)
		}
	}
	store.mu.Unlock()

	// 7. Shared checkpoint restore WITHOUT explicit grant has ZERO credentialRoutes!
	ckptDefaultReq := targetH.request()
	ckptDefaultReq.OperationID = "ckpt-restore-default"
	ckptFork, err := targetH.client.RestoreCheckpoint(ctx, receipt, ckptDefaultReq)
	mustOK(t, err)
	if len(ckptFork.Egress.CredentialRoutes) != 0 || ckptFork.Egress.HasCredentialRoutes() {
		t.Fatalf("shared checkpoint restore implicitly inherited credentialRoutes: %+v", ckptFork.Egress)
	}
	mustOK(t, targetH.client.Remove(ctx, ckptFork.ID))

	// 8. Shared checkpoint restore WITH explicit new grant ["github"] grants ONLY ["github"]!
	ckptRegrantReq := targetH.request()
	ckptRegrantReq.OperationID = "ckpt-restore-regrant"
	ckptRegrantReq.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"github"}}}
	ckptRegranted, err := targetH.client.RestoreCheckpoint(ctx, receipt, ckptRegrantReq)
	mustOK(t, err)
	if !slices.Equal(ckptRegranted.Egress.CredentialRoutes, []string{"github"}) {
		t.Fatalf("shared checkpoint explicit regrant got unexpected routes: %+v", ckptRegranted.Egress.CredentialRoutes)
	}
	checkGrant(ckptRegranted.Egress, "github", brokerCfg.Routes[1].Origin)
	mustOK(t, targetH.client.Remove(ctx, ckptRegranted.ID))

	// 9. Shared checkpoint restore with unauthorized route fails closed BEFORE import!
	ckptBadReq := targetH.request()
	ckptBadReq.OperationID = "ckpt-restore-bad"
	ckptBadReq.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"forbidden"}}}
	_, err = targetH.client.RestoreCheckpoint(ctx, receipt, ckptBadReq)
	var refusal *Error
	if !NotAccepted(err) || !errors.As(err, &refusal) || refusal.Code != "egress_not_permitted" {
		t.Fatalf("unauthorized checkpoint restore route expected egress_not_permitted refusal, got %v", err)
	}

	mustOK(t, sourceH.client.Remove(ctx, parent.ID))
}

func TestEgressBrokerRemoteHibernateCheckpointRestoreAndRecovery(t *testing.T) {
	dir := t.TempDir()
	const openaiSecret = "test-example-rh-alpha-aaaa"
	const githubSecret = "test-example-rh-beta-bbbb"
	openaiSecretPath := writeBrokerTestSecret(t, dir, "openai.secret", openaiSecret)
	githubSecretPath := writeBrokerTestSecret(t, dir, "github.secret", githubSecret)

	_, caPath, upPort := newBrokerTestHTTPSUpstream(t, dir, []string{"api.openai.test", "api.github.test"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	brokerCfg := &egressbroker.Config{
		Routes: []egressbroker.CredentialRouteConfig{
			{
				Name:                 "openai",
				Origin:               fmt.Sprintf("https://api.openai.test:%s", upPort),
				HeaderName:           "Authorization",
				HeaderPrefix:         "Bearer ",
				SecretFile:           openaiSecretPath,
				CAFile:               caPath,
				AllowPrivateUpstream: true,
				AllowedPrivateCIDRs:  []netip.Prefix{netip.MustParsePrefix(nodeBrokerFixtureIP + "/32")},
			},
			{
				Name:                 "github",
				Origin:               fmt.Sprintf("https://api.github.test:%s", upPort),
				HeaderName:           "X-Api-Key",
				SecretFile:           githubSecretPath,
				CAFile:               caPath,
				AllowPrivateUpstream: true,
				AllowedPrivateCIDRs:  []netip.Prefix{netip.MustParsePrefix(nodeBrokerFixtureIP + "/32")},
			},
		},
	}

	ctx := context.Background()
	store := remoteSuspensionS3(t)
	resCfg := worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20}
	resources, err := worker.NewNodeResources(resCfg)
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })

	sourceH := newHarnessConfig(t, resources, 12100, 12115)
	sourceH.cfg.NodeResources = resCfg
	sourceH.cfg.CheckpointStore = &store.config
	sourceH.cfg.EgressBroker = brokerCfg
	base := &suspensionStateEngine{stateEngine: sourceH.engine, paused: map[string]bool{}, freeze: map[string]string{}, pauseACK: map[string]bool{}, completed: map[string]worker.SuspensionIntent{}}
	model := newCheckpointModel(sourceH.engine)
	model.poolUUID = resources.Identity()
	sourceEngine := &remoteSuspensionEngine{suspensionStateEngine: base, checkpointBackend: model, model: model, portable: map[string]string{}, restoreIntents: map[string]worker.SuspensionIntent{}}
	sourceSvc := startRemoteSuspensionHarness(t, sourceH, sourceEngine, true)
	t.Cleanup(func() { sourceH.stop() })

	targetH, _ := checkpointHarness(t, store.nodeCheckpointS3, "target-rh-broker")
	targetH.agent.mu.Lock()
	targetH.agent.cfg.EgressBroker = brokerCfg
	targetH.agent.stopEgressBroker()
	mustOK(t, targetH.agent.startEgressBroker(targetH.agent.lifeCtx, nil))
	mustOK(t, targetH.agent.loadEgressCustody(ctx))
	targetH.agent.mu.Unlock()

	parentReq := sourceH.request()
	parentReq.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"openai"}}}
	parent, err := sourceSvc.Create(ctx, parentReq)
	mustOK(t, err)
	if !slices.Equal(parent.Egress.CredentialRoutes, []string{"openai"}) {
		t.Fatalf("parent missing credentialRoutes: %+v", parent.Egress)
	}
	remoteSusp, err := sourceSvc.(SuspensionService).Suspend(ctx, parent.ID, "remote", "remote-hib-broker-1")
	mustOK(t, err)
	if remoteSusp.State != "remote-hibernated" {
		t.Fatalf("expected remote-hibernated, got %s", remoteSusp.State)
	}
	suspRec, err := sourceH.agent.suspension(parent.ID)
	mustOK(t, err)
	if suspRec.Remote == nil || suspRec.Remote.Receipt.ID == "" {
		t.Fatalf("remote suspension missing published receipt: %+v", suspRec)
	}
	remoteReceipt := suspRec.Remote.Receipt
	dlDir := filepath.Join(t.TempDir(), "dl")
	mustOK(t, os.MkdirAll(dlDir, 0o700))
	mustOK(t, os.Chmod(dlDir, 0o700))
	remoteBundle, err := targetH.agent.checkpoints.Materialize(ctx, remoteReceipt, dlDir)
	mustOK(t, err)
	defer remoteBundle.Close()
	if remoteBundle.Spec.Version < 4 || remoteBundle.Spec.Egress == nil || !slices.Equal(remoteBundle.Spec.Egress.CredentialRoutes, []string{"openai"}) {
		t.Fatalf("remote-hibernate ForkSpec expected v4 retained credentialRoutes [openai], got %+v", remoteBundle.Spec.Egress)
	}

	githubOnly, err := egress.WithCredentialRoutes(*remoteBundle.Spec.Egress, []string{"github"})
	mustOK(t, err)
	if checkpointEgressMatches(remoteBundle.Spec, githubOnly) {
		t.Fatal("checkpointEgressMatches accepted mismatched non-empty credentialRoutes")
	}

	rhDefaultReq := targetH.request()
	rhDefaultReq.OperationID = "rh-ckpt-restore-default"
	rhFork, err := targetH.client.RestoreCheckpoint(ctx, remoteReceipt, rhDefaultReq)
	mustOK(t, err)
	if len(rhFork.Egress.CredentialRoutes) != 0 || rhFork.Egress.HasCredentialRoutes() {
		t.Fatalf("remote-hibernate checkpoint restore implicitly inherited parent credentialRoutes: %+v", rhFork.Egress)
	}
	if err := targetH.agent.validateCheckpointImportOwnership(ctx); err != nil {
		t.Fatalf("validateCheckpointImportOwnership failed after default v4 restore: %v", err)
	}
	mustOK(t, targetH.client.Remove(ctx, rhFork.ID))

	rhRegrantReq := targetH.request()
	rhRegrantReq.OperationID = "rh-ckpt-restore-regrant"
	rhRegrantReq.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"github"}}}
	rhRegranted, err := targetH.client.RestoreCheckpoint(ctx, remoteReceipt, rhRegrantReq)
	mustOK(t, err)
	if !slices.Equal(rhRegranted.Egress.CredentialRoutes, []string{"github"}) {
		t.Fatalf("remote-hibernate checkpoint explicit regrant got unexpected routes: %+v", rhRegranted.Egress)
	}
	if err := targetH.agent.validateCheckpointImportOwnership(ctx); err != nil {
		t.Fatalf("validateCheckpointImportOwnership failed after explicit-regrant v4 restore: %v", err)
	}
	mustOK(t, targetH.client.Remove(ctx, rhRegranted.ID))

	resumed, err := sourceSvc.(SuspensionService).Resume(ctx, parent.ID, "remote-wake-broker-1")
	mustOK(t, err)
	if !slices.Equal(resumed.Egress.CredentialRoutes, []string{"openai"}) ||
		!slices.Equal(resumed.Egress.CredentialRouteGrants, parent.Egress.CredentialRouteGrants) || resumed.Egress.Digest != parent.Egress.Digest {
		t.Fatalf("same-identity remote resume lost original credentialRoutes: %+v", resumed.Egress)
	}
	mustOK(t, sourceSvc.Remove(ctx, parent.ID))
}
