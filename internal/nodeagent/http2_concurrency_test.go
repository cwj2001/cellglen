package nodeagent

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestNodeMTLSMultiplexes300ConcurrentRequests(t *testing.T) {
	ca := newCA(t)
	a := &Agent{cfg: Config{ID: "node-a", TLS: ca.identity(t, "node-a")}}
	server, err := a.newHTTPServer()
	mustOK(t, err)
	tr, err := transport(ca.identity(t, "controller"), "controller", "node-a")
	mustOK(t, err)
	// A second connection must not hide an insufficient SETTINGS limit.
	tr.MaxConnsPerHost = 1
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	const count = 300
	entered := make(chan string, count)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != "controller" {
			http.Error(w, "expected mutually authenticated HTTP/2", http.StatusBadRequest)
			return
		}
		if r.URL.Path == "/warm" {
			w.Header().Set("Peer", r.RemoteAddr)
		} else {
			entered <- r.RemoteAddr
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	mustOK(t, err)
	served := make(chan error, 1)
	go func() { served <- server.ServeTLS(ln, "", "") }()
	defer func() {
		unblock()
		_ = server.Close()
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("ServeTLS: %v", err)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	url := "https://" + ln.Addr().String()
	get := func(path string) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+path, nil)
		if err != nil {
			return "", err
		}
		res, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		if res.ProtoMajor != 2 || res.StatusCode != http.StatusNoContent {
			return "", fmt.Errorf("%s: %s", res.Proto, res.Status)
		}
		return res.Header.Get("Peer"), nil
	}
	peer, err := get("/warm")
	mustOK(t, err)
	results := make(chan error, count)
	for range count {
		go func() {
			_, err := get("/hold")
			results <- err
		}()
	}
	for n := range count {
		select {
		case p := <-entered:
			if p != peer {
				t.Fatalf("stream used a second connection: %s vs %s", p, peer)
			}
		case err := <-results:
			t.Fatalf("request completed before all handlers entered (%d/%d): %v", n, count, err)
		case <-ctx.Done():
			t.Fatalf("only %d/%d requests in flight on one TLS connection", n, count)
		}
	}
	unblock()
	for range count {
		mustOK(t, <-results)
	}
}
