package datagateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"golang.org/x/sys/unix"
)

func TestOptionalTCPTLSConfig(t *testing.T) {
	cfg, _, _ := gatewayConfig(t)
	g, err := New(cfg)
	must(t, err)
	defer g.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	if g.ServeTCPTLSListener(t.Context(), l) == nil {
		t.Fatal("enabled listener without configuration")
	}
	cfg.TCPTLSListen = "127.0.0.1:0"
	if _, err := New(cfg); err == nil {
		t.Fatal("listener accepted missing domain")
	}
	cfg.SandboxDomain = "Apps.Example"
	cfg, err = NormalizeConfigFields(cfg)
	must(t, err)
	if cfg.TCPDomain != "apps.example" {
		t.Fatal("missing wildcard domain fallback")
	}
	for _, bad := range []string{"not-a-listen", ":-1", ":8081a", ":65536"} {
		c := cfg
		c.TCPTLSListen = bad
		if _, err := NormalizeConfigFields(c); err == nil {
			t.Fatal("invalid TCP TLS listener accepted")
		}
	}
	cfg.TCPTLS = &PublicTLS{}
	if _, err := New(cfg); err == nil {
		t.Fatal("empty dedicated identity fell back to HTTPS")
	}
	cfg.TCPTLS = nil
	blocked, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer blocked.Close()
	cfg.TCPTLSListen = blocked.Addr().String()
	conflict, err := New(cfg)
	must(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if conflict.Serve(ctx) == nil {
		t.Fatal("HTTPS continued with a failed TCP bind")
	}
}

type tcpAcceptScript func() (net.Conn, error)

func (f tcpAcceptScript) Accept() (net.Conn, error) { return f() }
func (tcpAcceptScript) Close() error                { return nil }
func (tcpAcceptScript) Addr() net.Addr              { return &net.TCPAddr{} }

type timeoutAcceptError struct{ error }

func (timeoutAcceptError) Timeout() bool { return true }

type temporaryAcceptError struct{ error }

func (temporaryAcceptError) Temporary() bool { return true }

func TestDynamicTCPTLSAcceptBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewHandlerWithOptions(nil, HandlerOptions{})
		conn, peer := net.Pipe()
		defer conn.Close()
		peer.Close()
		domain := func() string { return "tcp.example" }
		start := time.Now()
		var attempt int
		var reported []error
		steps := []struct {
			waitMS int
			err    error
		}{
			{0, timeoutAcceptError{errors.New("timeout")}},
			{5, temporaryAcceptError{errors.New("temporary")}},
			{10, unix.EMFILE},
			{20, unix.ENFILE},
			{40, unix.ECONNABORTED},
			{80, unix.ECONNRESET},
			{160, unix.EAGAIN},
			{320, unix.EINTR},
			{640, unix.ENOBUFS},
			{1000, unix.ENOMEM},
			{1000, nil}, // Successful accept must reset the delay.
			{0, unix.EINTR},
			{5, net.ErrClosed},
		}
		listener := tcpAcceptScript(func() (net.Conn, error) {
			if attempt >= len(steps) {
				t.Fatal("retry after terminal failure")
			}
			step := steps[attempt]
			if got, want := time.Since(start), time.Duration(step.waitMS)*time.Millisecond; got != want {
				t.Errorf("accept %d after %s, want %s", attempt, got, want)
			}
			attempt++
			start = time.Now()
			if step.err == nil {
				return conn, nil
			}
			if errno, ok := step.err.(unix.Errno); ok {
				return nil, &net.OpError{Op: "accept", Err: os.NewSyscallError("accept4", errno)}
			}
			return nil, fmt.Errorf("accept: %w", step.err)
		})
		err := h.ServeDynamicTCPTLSListenerWithFatalHook(t.Context(), listener, domain, new(core.CertReloader), func(err error) {
			reported = append(reported, err)
		})
		if attempt != len(steps) || err == nil || err.Error() != "gateway TCP TLS listener stopped" ||
			len(reported) != 1 || reported[0] != err {
			t.Fatalf("accept attempts=%d, return=%v, reported=%v", attempt, err, reported)
		}
	})
}

func TestDynamicTCPTLSAcceptCancellation(t *testing.T) {
	for _, duringBackoff := range []bool{false, true} {
		name := "terminal_accept"
		want := time.Duration(0)
		if duringBackoff {
			name = "transient_backoff"
			want = time.Millisecond
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				h := NewHandlerWithOptions(nil, HandlerOptions{})
				var attempts int
				listener := tcpAcceptScript(func() (net.Conn, error) {
					attempts++
					if duringBackoff && attempts == 1 {
						return nil, unix.EMFILE
					}
					cancel()
					return nil, net.ErrClosed
				})
				if duringBackoff {
					timer := time.AfterFunc(want, cancel)
					defer timer.Stop()
				}
				start := time.Now()
				err := h.ServeDynamicTCPTLSListenerWithFatalHook(ctx, listener, func() string { return "tcp.example" }, new(core.CertReloader), func(err error) {
					t.Errorf("canceled listener reported a failure: %v", err)
				})
				if elapsed := time.Since(start); err != nil || elapsed != want || attempts != 1 {
					t.Fatalf("canceled listener: attempts=%d elapsed=%s (want %s) err=%v", attempts, elapsed, want, err)
				}
			})
		})
	}
}

// net.Pipe never buffers. Hold each interrupted Write just before it returns
// so that permit ownership can be checked independently of socket teardown.
type stalledTunnelConn struct {
	net.Conn
	entered, interrupted chan struct{}
	resume               chan struct{}
}

func (c *stalledTunnelConn) Write(p []byte) (int, error) {
	if c.entered == nil {
		return c.Conn.Write(p)
	}
	close(c.entered)
	n, err := c.Conn.Write(p)
	close(c.interrupted)
	<-c.resume
	return n, err
}

type leasedTunnelTransport struct {
	guest net.Conn
	lease context.Context
}

func (l leasedTunnelTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	h := http.Header{"Upgrade": {guestproxy.TCPTunnelUpgradeProtocol}}
	h.Set(guestproxy.HeaderTCPTunnelVersion, guestproxy.TCPTunnelProtocolVersion)
	return &http.Response{StatusCode: http.StatusSwitchingProtocols, Header: h, Body: l.guest, Request: r.WithContext(l.lease)}, nil
}

func TestColocatedTLSRevocationInterruptsBlockedWrites(t *testing.T) {
	ca := newCA(t)
	files := ca.identity("tcp.example")
	cert, err := tls.LoadX509KeyPair(files.CertFile, files.KeyFile)
	must(t, err)
	raw, downstream := net.Pipe()
	defer downstream.Close()
	outer := &stalledTunnelConn{Conn: raw}
	defer outer.Close()
	server := tls.Server(outer, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true})
	client := tls.Client(downstream, &tls.Config{ServerName: "tcp.example", RootCAs: ca.roots})
	handshake := make(chan error, 1)
	go func() { handshake <- server.HandshakeContext(t.Context()) }()
	must(t, client.HandshakeContext(t.Context()))
	must(t, <-handshake)

	upstream, guest := net.Pipe()
	defer guest.Close()
	inner := &stalledTunnelConn{Conn: upstream}
	defer inner.Close()
	for _, c := range []*stalledTunnelConn{outer, inner} {
		c.entered, c.interrupted, c.resume = make(chan struct{}), make(chan struct{}), make(chan struct{})
		defer func() {
			select {
			case <-c.resume:
			default:
				close(c.resume)
			}
		}()
	}
	lease, revoke := context.WithCancel(t.Context())
	defer revoke()
	target := forwardingOrigin{target: url.URL{Scheme: "http", Host: "guest"}, transport: leasedTunnelTransport{inner, lease}}
	h := NewHandlerWithOptions(nil, HandlerOptions{MaxConcurrentTCPTunnels: 1})
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.serveSignedTCP(t.Context(), server, guestproxy.TCPSNIAuth{SandboxID: "sandbox", Port: 3000}, target)
	}()
	go client.Write([]byte("request"))
	go guest.Write([]byte("reply"))
	for _, c := range []*stalledTunnelConn{outer, inner} {
		select {
		case <-c.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("copy did not enter a blocked write")
		}
	}
	revoke()
	deadline := time.After(250 * time.Millisecond)
	for _, c := range []*stalledTunnelConn{outer, inner} {
		select {
		case <-c.interrupted:
		case <-deadline:
			t.Fatal("revocation waited on a blocked tunnel write")
		}
		if h.tunnels.Active() != 1 {
			t.Fatal("permit released before both copies exited")
		}
		close(c.resume)
	}
	select {
	case <-done:
		if h.tunnels.Active() != 0 {
			t.Fatal("revoked tunnel retained its permit")
		}
	case <-deadline:
		t.Fatal("revoked tunnel did not join both copies")
	}
}

func TestSignedTLSFirstGateway(t *testing.T) {
	cfg, ca, nodeFiles := gatewayConfig(t)
	cfg.MetricsAPIKeySHA256 = metricsTestDigest()
	cfg.TCPTLSListen, cfg.SandboxDomain = "127.0.0.1:0", "apps.example"
	cfg.TCPDomain = "tcp.example"
	cfg.MaxConcurrentTCPTunnels = 1
	leaf := ca.identity("*.tcp.example")
	cfg.TCPTLS = &PublicTLS{CertFile: leaf.CertFile, KeyFile: leaf.KeyFile}
	id := nodeSandboxID(t, cfg.ClusterID, cfg.Nodes[0])
	const token = "only-the-execution-owner-has-this-signing-key"
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer backend.Close()
	const port = uint16(6379)
	var accepted atomic.Int32
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() { defer c.Close(); c.SetDeadline(time.Now().Add(10 * time.Second)); io.Copy(c, c) }()
		}
	}()
	i := core.Instance{ID: id, AccessToken: token, Ports: []core.PortMapping{{GuestPort: int(port)}}, Metadata: map[string]string{guestproxy.TCPPortsMetadata: id + ":[" + strconv.Itoa(int(port)) + "]"}}
	var calls atomic.Int32
	node := cfg.Nodes[0]
	relay := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != cfg.GatewayIdentity || r.Header.Get(nodeagent.HeaderNodeID) != node.ID || r.Header.Get(nodeagent.HeaderIncarnation) != node.Incarnation || r.Header.Get(nodeagent.HeaderGeneration) != "1" || r.URL.Path != "/v1/executions/"+id+"/" || r.Header.Get("X-Access-Token") != "" || r.Header.Get(guestproxy.HeaderTCPSNIExp) == "" || r.Header.Get(guestproxy.HeaderTCPSNISig) == "" {
			t.Error("incorrect relay identity, path or credential")
			w.WriteHeader(403)
			return
		}
		selected, problem := guestproxy.InspectWithOptions(r, "/", guestproxy.InspectOptions{AllowPublicAppHeader: true})
		if problem != nil || selected.CheckAccess(&i, nil) != nil {
			w.WriteHeader(401)
			return
		}
		guestproxy.ServeTCPTunnel(r.Context(), w, r, guestproxy.TCPTunnelOptions{
			PeerIP: "127.0.0.1", Policy: guestproxy.TCPTunnelPolicy{Instance: &i, TCPPorts: []uint16{port}},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != "127.0.0.1:6379" {
					t.Error("wrong sandbox address")
				}
				return (&net.Dialer{}).DialContext(ctx, network, backend.Addr().String())
			},
		})
	}))
	relay.TLS, err = nodeagent.ServerTLS(nodeFiles)
	must(t, err)
	relay.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	relay.StartTLS()
	defer relay.Close()
	cfg.Nodes[0].URL = relay.URL
	g, err := New(cfg)
	must(t, err)
	defer g.Close()
	listener, err := net.Listen("tcp", cfg.TCPTLSListen)
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- g.ServeTCPTLSListener(ctx, listener) }()
	mint := func(key, sid string, exp time.Time) string {
		host, err := guestproxy.MintTCPSNIHost(key, sid, port, cfg.TCPDomain, exp)
		must(t, err)
		return host
	}
	future := time.Now().Add(time.Minute)
	host := mint(token, id, future)
	dial := func(host string, version uint16, protos ...string) (*tls.Conn, error) {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", listener.Addr().String(), &tls.Config{RootCAs: ca.roots, ServerName: host, MinVersion: version, MaxVersion: version, NextProtos: protos})
		if err == nil {
			conn.SetDeadline(time.Now().Add(3 * time.Second))
		}
		return conn, err
	}
	other, _ := core.NewExecutionID("aaaaaaa", false)
	for _, sni := range []string{"127.0.0.1", "malformed.tcp.example", mint(token, id, time.Now().Add(-time.Second)), mint(token, other, future), strings.Replace(host, "tcp.example", "apps.example", 1)} {
		if c, err := dial(sni, tls.VersionTLS13); err == nil {
			c.Close()
			t.Fatal("invalid SNI completed handshake")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("bad SNI contacted owner")
	}
	closed := func(c *tls.Conn) {
		t.Helper()
		defer c.Close()
		var b [1]byte
		n, err := c.Read(b[:])
		var timeout net.Error
		if n != 0 || err == nil || errors.As(err, &timeout) && timeout.Timeout() {
			t.Fatalf("tunnel not promptly closed: %d %v", n, err)
		}
	}
	bad, err := dial(mint("wrong", id, future), tls.VersionTLS13)
	must(t, err)
	closed(bad)
	if calls.Load() != 1 || accepted.Load() != 0 {
		t.Fatal("forged MAC opened a guest socket")
	}
	echo := func(c *tls.Conn) {
		t.Helper()
		const msg = "\x00\xff\r\n*1\r\n$4\r\nPING\r\n"
		_, err := io.WriteString(c, msg)
		must(t, err)
		b := make([]byte, len(msg))
		_, err = io.ReadFull(c, b)
		must(t, err)
		if string(b) != msg {
			t.Fatal("non-opaque payload")
		}
	}
	first, err := dial(host, tls.VersionTLS12)
	must(t, err)
	defer first.Close()
	echo(first)
	const tlsActive = `cellglen_gateway_active_tcp_tunnels{transport="tls_sni"}`
	requireGatewaySample(t, gatewayMetricsText(t, g.data.metrics), tlsActive, "1")
	full, err := dial(host, tls.VersionTLS13)
	must(t, err)
	closed(full)
	if calls.Load() != 2 {
		t.Fatal("full listener contacted a node")
	}
	ca.identity("*.tcp.example")
	must(t, g.reloadTLS())
	echo(first)
	must(t, first.CloseWrite())
	if data, err := io.ReadAll(first); err != nil || len(data) != 0 {
		t.Fatalf("unclean FIN: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for g.data.tunnels.Active() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	pg, err := dial(host, tls.VersionTLS13, "postgresql")
	must(t, err)
	if pg.ConnectionState().NegotiatedProtocol != "postgresql" || first.ConnectionState().PeerCertificates[0].Equal(pg.ConnectionState().PeerCertificates[0]) {
		t.Fatal("ALPN or certificate rotation failed")
	}
	echo(pg)
	must(t, g.SetNodes(nil))
	closed(pg)
	stalled, err := net.Dial("tcp", listener.Addr().String())
	must(t, err)
	defer stalled.Close()
	cancel()
	select {
	case err := <-done:
		must(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("handshake prevented shutdown")
	}
	if g.data.tunnels.Active() != 0 {
		t.Fatal("leaked permit")
	}
	body := gatewayMetricsText(t, g.data.metrics)
	requireGatewaySample(t, body, tlsActive, "0")
	requireGatewaySample(t, body, `cellglen_gateway_tls_tcp_handshakes_total{result="ok"}`, "4")
	const rejected = `cellglen_gateway_tls_tcp_handshakes_total{result="rejected"}`
	// The final idle socket may or may not have been accepted before shutdown.
	if !strings.Contains(body, rejected+" 6\n") {
		requireGatewaySample(t, body, rejected, "5")
	}
	requireGatewaySample(t, body, `cellglen_gateway_upstream_forward_errors_total{transport="tls_sni"}`, "1")
}
