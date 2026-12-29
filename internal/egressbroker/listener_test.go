package egressbroker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func testSlotTLSConfig(t *testing.T, host string) (*tls.Config, *x509.CertPool) {
	t.Helper()
	ca, err := GenerateEphemeralCA("sbx-listener-test")
	if err != nil {
		t.Fatalf("GenerateEphemeralCA: %v", err)
	}
	t.Cleanup(ca.Close)
	cert, err := ca.MintLeafCert(host)
	if err != nil {
		t.Fatalf("MintLeafCert: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("AppendCertsFromPEM failed")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*cert},
	}, pool
}

func TestSlotBrokerListenerDropConnectionsPreservesListenerAndAbortsInFlight(t *testing.T) {
	tlsCfg, pool := testSlotTLSConfig(t, "api.example.test")

	inFlightStarted := make(chan struct{})
	inFlightCancelled := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hold":
			close(inFlightStarted)
			<-r.Context().Done()
			close(inFlightCancelled)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}
	})

	ln, err := ListenSlot(SlotBrokerListenerConfig{
		ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"),
		PinnedPeer: netip.MustParseAddr("127.0.0.1"),
		TLSConfig:  tlsCfg,
		Handler:    handler,
	})
	if err != nil {
		t.Fatalf("ListenSlot: %v", err)
	}
	defer ln.Close()
	addr := ln.Addr()

	// 1. Establish a keep-alive TLS connection (remains idle in server after /ok).
	keepAliveClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "api.example.test", RootCAs: pool},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp4", addr.String())
			},
			ForceAttemptHTTP2: false,
		},
		Timeout: 3 * time.Second,
	}
	defer keepAliveClient.CloseIdleConnections()
	resp, err := keepAliveClient.Get("https://api.example.test/ok")
	if err != nil {
		t.Fatalf("initial keep-alive request failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	// 2. Start an in-flight blocked request on a second connection.
	holdClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "api.example.test", RootCAs: pool},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp4", addr.String())
			},
			ForceAttemptHTTP2: false,
		},
	}
	holdDone := make(chan error, 1)
	go func() {
		r, gerr := holdClient.Get("https://api.example.test/hold")
		if r != nil {
			r.Body.Close()
		}
		holdDone <- gerr
	}()

	select {
	case <-inFlightStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight request did not reach handler")
	}

	// 3. DropConnections must abort in-flight request AND sever idle sockets
	//    while keeping the listening socket bound on the exact same port.
	ln.DropConnections()

	select {
	case <-inFlightCancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("DropConnections did not cancel in-flight handler context")
	}
	select {
	case gerr := <-holdDone:
		if gerr == nil {
			t.Fatal("expected in-flight client request to fail after DropConnections")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight client did not unblock after DropConnections")
	}

	// 4. Reusing the previously idle keep-alive client MUST NOT reuse the old
	//    TLS connection (proving DropConnections severed idle keep-alive sockets),
	//    and a fresh dial on the exact same bound address must succeed immediately.
	var reusedOldConn bool
	req2, err := http.NewRequestWithContext(
		httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { reusedOldConn = info.Reused },
		}),
		http.MethodGet,
		"https://api.example.test/ok",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	resp2, err := keepAliveClient.Do(req2)
	if err != nil {
		t.Fatalf("post-drop request failed: %v", err)
	}
	body, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if reusedOldConn {
		t.Fatal("expected DropConnections to sever idle keep-alive TLS socket (client reused old conn)")
	}
	if resp2.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("unexpected post-drop response: status=%d body=%q", resp2.StatusCode, body)
	}
}

func TestSlotBrokerListenerCloseJoinsTLSAuthorization(t *testing.T) {
	const host = "join.example.test"
	tlsCfg, roots := testSlotTLSConfig(t, host)
	entered, cancelled, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	releaseAuth := sync.OnceFunc(func() { close(release) })
	tlsCfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		close(entered)
		<-hello.Context().Done()
		close(cancelled)
		<-release
		close(finished)
		return nil, ErrRouteDenied
	}
	l, err := ListenSlot(SlotBrokerListenerConfig{
		ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"),
		PinnedPeer: netip.MustParseAddr("127.0.0.1"),
		TLSConfig:  tlsCfg,
		Handler:    http.NotFoundHandler(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	defer releaseAuth()

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	dialer := tls.Dialer{Config: &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12}}
	dialed := make(chan error, 1)
	go func() {
		c, err := dialer.DialContext(ctx, "tcp", l.Addr().String())
		if c != nil {
			_ = c.Close()
		}
		dialed <- err
	}()
	select {
	case <-entered:
	case err := <-dialed:
		t.Fatalf("TLS authorization did not start: %v", err)
	case <-ctx.Done():
		t.Fatal("TLS authorization did not start")
	}

	closed := make(chan error, 1)
	go func() { closed <- l.Close() }()
	select {
	case <-cancelled:
	case <-ctx.Done():
		t.Fatal("listener did not cancel in-flight TLS authorization")
	}
	select {
	case <-closed:
		t.Fatal("listener closed before TLS authorization finished")
	case <-time.After(25 * time.Millisecond):
	}
	releaseAuth()
	select {
	case <-closed:
		select {
		case <-finished:
		default:
			t.Fatal("TLS authorization still running after close")
		}
	case <-ctx.Done():
		t.Fatal("listener did not close after TLS authorization finished")
	}
	if err := <-dialed; err == nil {
		t.Fatal("TLS handshake succeeded while closing the listener")
	}
}

func TestSlotBrokerListenerRetriesTransientEADDRINUSE(t *testing.T) {
	tlsCfg, _ := testSlotTLSConfig(t, "retry.example.test")

	blocker, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("blocker listen: %v", err)
	}
	addr := blocker.Addr().(*net.TCPAddr).AddrPort()

	go func() {
		time.Sleep(25 * time.Millisecond)
		_ = blocker.Close()
	}()

	ln, err := ListenSlot(SlotBrokerListenerConfig{
		ListenAddr: addr,
		PinnedPeer: netip.MustParseAddr("127.0.0.1"),
		TLSConfig:  tlsCfg,
		Handler:    http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
	})
	if err != nil {
		t.Fatalf("ListenSlot did not recover from transient EADDRINUSE: %v", err)
	}
	defer ln.Close()
	if ln.Addr() != addr {
		t.Fatalf("expected bound addr %s, got %s", addr, ln.Addr())
	}
}
