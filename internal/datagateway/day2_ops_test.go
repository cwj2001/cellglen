package datagateway

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
)

func TestGatewayProbesFollowDirectory(t *testing.T) {
	cfg, _, _ := gatewayConfig(t)
	g, err := New(cfg)
	must(t, err)
	defer g.Close()
	check := func(path string, code int, check string, ok bool) {
		t.Helper()
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path+"?verbose", nil))
		var result struct {
			Ready  bool            `json:"ready"`
			Checks map[string]bool `json:"checks"`
		}
		must(t, json.Unmarshal(w.Body.Bytes(), &result))
		if value, present := result.Checks[check]; !present || value != ok || w.Code != code || result.Ready != ok {
			t.Fatalf("%s: status %d body %s", path, w.Code, w.Body)
		}
	}
	check("/readyz", 200, "nodes", true)
	must(t, g.SetNodes(nil))
	check("/readyz", 503, "nodes", false)
	check("/livez", 200, "process", true)
	must(t, g.SetNodes(cfg.Nodes))
	check("/readyz", 200, "nodes", true)
	for _, path := range []string{"/livez", "/readyz"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("E2b-Sandbox-Id", "invalid")
		g.ServeHTTP(w, r)
		if w.Code == 200 || strings.Contains(w.Body.String(), `"checks"`) {
			t.Fatalf("intercepted selected guest request: %s", path)
		}
	}
}

func TestGatewayTLSRotationPreservesStreamAndTrace(t *testing.T) {
	cfg, ca, files := gatewayConfig(t)
	const parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	finish := make(chan struct{})
	relay := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.Version != tls.VersionTLS13 || r.TLS.PeerCertificates[0].Subject.CommonName != cfg.GatewayIdentity {
			t.Error("node client identity changed")
		}
		w.Header().Set("Client-Serial", r.TLS.PeerCertificates[0].SerialNumber.String())
		w.Header().Set("Node-Trace", r.Header.Get("traceparent"))
		w.Header().Set("Connection", "close")
		if r.URL.Query().Has("stream") {
			w.(http.Flusher).Flush()
			select {
			case <-finish:
			case <-r.Context().Done():
				return
			}
		}
		_, _ = io.WriteString(w, "complete")
	}))
	var err error
	relay.TLS, err = nodeagent.ServerTLS(files)
	must(t, err)
	relay.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	relay.StartTLS()
	t.Cleanup(relay.Close)
	cfg.Nodes[0].URL = relay.URL
	g, err := New(cfg)
	must(t, err)
	client, base := serveGateway(t, g, ca)
	client.Transport.(*http.Transport).DisableKeepAlives = true
	id := nodeSandboxID(t, cfg.ClusterID, cfg.Nodes[0])
	call := func(query string) *http.Response {
		t.Helper()
		r := dataRequest(t, t.Context(), http.MethodGet, base+"/files?path=%2Ftmp%2Fprobe"+query, id)
		r.Header.Set("traceparent", parent)
		res, err := client.Do(r)
		must(t, err)
		trace := res.Header.Get("Node-Trace")
		span, err := observability.ParseTraceparent(trace)
		if err != nil || !span.IsSampled() || span.TraceID.String() != parent[3:35] || trace == parent || res.Header.Get("traceparent") != trace {
			t.Fatalf("invalid propagated span: %d %q %v", res.StatusCode, trace, err)
		}
		return res
	}
	read := func(res *http.Response) {
		t.Helper()
		b, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || string(b) != "complete" {
			t.Fatalf("stream interrupted: %q %v", b, err)
		}
	}
	first := call("&stream=1")
	defer first.Body.Close()
	ca.identity("public-data")
	ca.identity(cfg.GatewayIdentity)
	must(t, g.reloadTLS())
	second := call("")
	read(second)
	if first.TLS.PeerCertificates[0].Equal(second.TLS.PeerCertificates[0]) || first.Header.Get("Client-Serial") == second.Header.Get("Client-Serial") {
		t.Fatal("new handshakes did not pick up both replacements")
	}
	close(finish)
	read(first)
}

func TestGatewayTLSWatchRejectsInvalidKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, ca, _ := gatewayConfig(t)
		g, err := New(cfg)
		must(t, err)
		defer g.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		hup := make(chan os.Signal, 1)
		failures := 0
		go g.WatchCredentials(ctx, "", time.Minute, hup, func(error) { failures++ })
		synctest.Wait()
		first, _ := g.tls.GetCertificate(nil)
		client, _ := g.clientCert.GetClientCertificate(nil)
		must(t, os.Chmod(cfg.PublicTLS.KeyFile, 0400))
		must(t, os.Link(cfg.TLS.KeyFile, cfg.TLS.KeyFile+".linked"))
		hup <- syscall.SIGHUP
		synctest.Wait()
		got, _ := g.tls.GetCertificate(nil)
		peer, _ := g.clientCert.GetClientCertificate(nil)
		if got != first || peer != client || failures != 1 {
			t.Fatal("unsafe key replaced a working identity")
		}
		must(t, os.Chmod(cfg.PublicTLS.KeyFile, 0600))
		must(t, os.Remove(cfg.TLS.KeyFile+".linked"))
		ca.identity("public-data")
		ca.identity(cfg.GatewayIdentity)
		time.Sleep(time.Minute)
		synctest.Wait()
		got, _ = g.tls.GetCertificate(nil)
		peer, _ = g.clientCert.GetClientCertificate(nil)
		if got.Leaf.Equal(first.Leaf) || peer.Leaf.Equal(client.Leaf) || failures != 1 {
			t.Fatal("watch did not recover after files were repaired")
		}
	})
}
