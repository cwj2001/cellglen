package datagateway

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Channel-backed Accept and net.Pipe keep real TLS/HTTP serving in a synctest
// bubble, so endpoint propagation can be tested without real-time deadlines.
type drainTestListener struct {
	incoming chan net.Conn
	closed   chan struct{}
	once     sync.Once
}

func (l *drainTestListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.incoming:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *drainTestListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *drainTestListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func (l *drainTestListener) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	var err error
	select {
	case l.incoming <- server:
		return client, nil
	case <-l.closed:
		err = net.ErrClosed
	case <-ctx.Done():
		err = ctx.Err()
	}
	client.Close()
	server.Close()
	return nil, err
}

func TestGatewayWithdrawsReadinessBeforeListenerDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, ca, _ := gatewayConfig(t)
		g, err := New(cfg)
		must(t, err)
		const delay = 3 * time.Second
		g.SetShutdownDrainDelay(delay)
		listener := &drainTestListener{incoming: make(chan net.Conn), closed: make(chan struct{})}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- g.ServeListener(ctx, listener) }()
		transport := &http.Transport{
			DialContext: listener.dial, TLSClientConfig: &tls.Config{RootCAs: ca.roots}, DisableKeepAlives: true,
		}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport}
		check := func(path string, want int) {
			t.Helper()
			res, err := client.Get("https://127.0.0.1" + path)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			res.Body.Close()
			if res.StatusCode != want {
				t.Fatalf("%s got %d, want %d", path, res.StatusCode, want)
			}
		}

		check("/readyz", http.StatusOK)
		cancel()
		synctest.Wait()
		check("/readyz", http.StatusServiceUnavailable)
		check("/livez", http.StatusOK)
		time.Sleep(delay - time.Millisecond)
		check("/healthz", http.StatusNoContent)
		time.Sleep(time.Millisecond)
		must(t, <-done)
		select {
		case <-listener.closed:
		default:
			t.Fatal("shutdown returned without closing the listener")
		}
	})
}
