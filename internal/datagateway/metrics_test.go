package datagateway

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

const metricsTestKey = "standalone-scrape-credential"

func metricsTestDigest() string {
	sum := sha256.Sum256([]byte(metricsTestKey))
	return hex.EncodeToString(sum[:])
}

func TestGatewayMetricsKeyConfiguration(t *testing.T) {
	cfg, _, _ := gatewayConfig(t)
	path := filepath.Join(t.TempDir(), "gateway.json")
	writeConfig := func() {
		payload, err := json.Marshal(cfg)
		must(t, err)
		must(t, os.WriteFile(path, payload, 0600))
	}
	for _, value := range []string{strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("z", 64), " " + metricsTestDigest(), metricsTestDigest() + "\n"} {
		cfg.MetricsAPIKeySHA256 = value
		writeConfig()
		if _, err := Load(path); err == nil {
			t.Fatal("configuration load accepted a malformed digest")
		}
		if _, err := NormalizeConfigFields(cfg); err == nil {
			t.Fatal("normalization accepted a malformed digest")
		}
		if gateway, err := New(cfg); err == nil {
			gateway.Close()
			t.Fatal("gateway accepted a malformed digest")
		}
	}
	cfg.MetricsAPIKeySHA256 = strings.ToUpper(metricsTestDigest())
	writeConfig()
	loaded, err := Load(path)
	must(t, err)
	if loaded.MetricsAPIKeySHA256 != cfg.MetricsAPIKeySHA256 {
		t.Fatal("metrics digest not loaded from metricsApiKeySha256")
	}
	g, err := New(loaded)
	must(t, err)
	defer g.Close()
	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("X-API-KEY", metricsTestKey)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, request)
	if w.Code != http.StatusOK {
		t.Fatal("valid uppercase hex digest did not authenticate the key")
	}
}

func TestGatewayMetricsScrapeAuthAndRouting(t *testing.T) {
	cfg, ca, nodeFiles := gatewayConfig(t)
	cfg.MetricsAPIKeySHA256 = metricsTestDigest()
	cfg.SandboxDomain = "apps.example"
	cfg.PublicAppPorts = []int{8080}
	id := nodeSandboxID(t, cfg.ClusterID, cfg.Nodes[0])
	const guestBody = "guest metrics\n"
	relay := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/executions/"+id+"/metrics" || len(r.Header.Values("X-API-KEY")) != 0 {
			t.Error("sandbox metrics were misrouted or received the scraper credential")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, guestBody)
	}))
	var err error
	relay.TLS, err = nodeagent.ServerTLS(nodeFiles)
	must(t, err)
	relay.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	relay.StartTLS()
	defer relay.Close()
	cfg.Nodes[0].URL = relay.URL
	client, base := startGateway(t, cfg, ca)
	scrape := func(req *http.Request) (int, http.Header, string) {
		t.Helper()
		res, err := client.Do(req)
		must(t, err)
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		must(t, err)
		return res.StatusCode, res.Header, string(body)
	}
	for _, keys := range [][]string{nil, {""}, {"bad"}, {metricsTestKey, "bad"}, {metricsTestKey, metricsTestKey}, {metricsTestKey + "," + metricsTestKey}, {metricsTestDigest()}} {
		req, err := http.NewRequest(http.MethodGet, base+"/metrics", nil)
		must(t, err)
		for _, key := range keys {
			req.Header.Add("x-api-key", key)
		}
		status, headers, body := scrape(req)
		if status != http.StatusUnauthorized || headers.Get("Cache-Control") != "no-store" || strings.Contains(body, "cellglen_gateway_") {
			t.Fatalf("scrape auth bypass or cacheable denial: status=%d headers=%v", status, headers)
		}
	}
	req, err := http.NewRequest(http.MethodGet, base+"/metrics", nil)
	must(t, err)
	req.Header.Set("X-API-KEY", metricsTestKey)
	status, headers, body := scrape(req)
	if status != http.StatusOK || headers.Get("Cache-Control") != "no-store" || headers.Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("authorized metrics response = %d %v", status, headers)
	}
	requireGatewaySample(t, body, `cellglen_gateway_http_request_duration_seconds_count`, "0")
	for _, guest := range []*http.Request{dataRequest(t, t.Context(), http.MethodGet, base+"/metrics", id), req.Clone(t.Context())} {
		guest.Header.Set("X-API-KEY", metricsTestKey)
		if guest.Header.Get("E2b-Sandbox-Id") == "" {
			guest.Host = "8080-" + id + ".apps.example"
		}
		if status, _, body := scrape(guest); status != http.StatusAccepted || body != guestBody {
			t.Fatalf("selected guest /metrics was intercepted: status=%d body=%q", status, body)
		}
	}
	for _, target := range []struct{ method, path string }{{http.MethodPost, "/metrics"}, {http.MethodGet, "/metri%63s"}, {http.MethodGet, "/metrics/"}} {
		req, err := http.NewRequest(target.method, base+target.path, nil)
		must(t, err)
		req.Header.Set("X-API-KEY", metricsTestKey)
		if status, _, body := scrape(req); status < 400 || strings.Contains(body, "cellglen_gateway_") {
			t.Fatalf("metrics exposed at %s %s: status=%d", target.method, target.path, status)
		}
	}
	cfg.MetricsAPIKeySHA256 = ""
	disabled, err := New(cfg)
	must(t, err)
	defer disabled.Close()
	for _, handler := range []http.Handler{disabled, NewHandler(nil)} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req.Clone(t.Context()))
		if w.Code < 400 || strings.Contains(w.Body.String(), "cellglen_gateway_") {
			t.Fatal("gateway metrics exposed without a standalone scrape key")
		}
	}
}

func TestGatewayMetricsHTTPProxyOutcomes(t *testing.T) {
	const extensionMethod = "PRIVATE-PROBE-123"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("fail") {
		case "setup", "body":
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			if r.URL.Query().Get("fail") == "body" {
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\npart")
			}
			return
		}
		if r.Method == extensionMethod {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "guest result")
	}))
	defer origin.Close()
	h := instrumentedGatewayHandler(t, origin.URL)
	done := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { done <- struct{}{} }()
		h.ServeHTTP(w, r)
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	for _, tc := range []struct {
		method, path, body string
		status, port       int
		truncated          bool
	}{
		{http.MethodGet, "/files", "guest result", http.StatusCreated, 49983, false},
		{extensionMethod, "/app", "", http.StatusServiceUnavailable, 8080, false},
		{http.MethodGet, "/freeze", "", http.StatusForbidden, 49983, false},
		{http.MethodGet, "/files?fail=setup", "", http.StatusBadGateway, 49983, false},
		{http.MethodGet, "/files?fail=body", "part", http.StatusOK, 49983, true},
	} {
		r := dataRequest(t, t.Context(), tc.method, server.URL+tc.path, "sandbox")
		r.Header.Set("E2b-Sandbox-Port", strconv.Itoa(tc.port))
		res, err := client.Do(r)
		must(t, err)
		body, bodyErr := io.ReadAll(res.Body)
		res.Body.Close()
		waitStreamHandler(t, done)
		if res.StatusCode != tc.status || tc.body != "" && string(body) != tc.body || (bodyErr != nil) != tc.truncated {
			t.Fatalf("%s %s: status=%d body=%q err=%v", tc.method, tc.path, res.StatusCode, body, bodyErr)
		}
	}
	body := gatewayMetricsText(t, h.metrics)
	for sample, want := range map[string]string{
		`cellglen_gateway_http_requests_total{method="GET",status_class="1xx"}`:    "0",
		`cellglen_gateway_http_requests_total{method="GET",status_class="2xx"}`:    "2",
		`cellglen_gateway_http_requests_total{method="GET",status_class="4xx"}`:    "1",
		`cellglen_gateway_http_requests_total{method="GET",status_class="5xx"}`:    "1",
		`cellglen_gateway_http_requests_total{method="OTHER",status_class="5xx"}`:  "1",
		`cellglen_gateway_http_request_duration_seconds_bucket{le="+Inf"}`:         "5",
		`cellglen_gateway_http_request_duration_seconds_count`:                     "5",
		`cellglen_gateway_upstream_forward_errors_total{transport="http"}`:         "2",
		`cellglen_gateway_upstream_forward_errors_total{transport="http_upgrade"}`: "0",
		`cellglen_gateway_upstream_forward_errors_total{transport="tls_sni"}`:      "0",
	} {
		requireGatewaySample(t, body, sample, want)
	}
	if strings.Contains(body, extensionMethod) || strings.Contains(body, "sandbox") {
		t.Fatal("unbounded request metadata reached the scrape")
	}
}

func TestGatewayMetricsActiveHTTPUpgrades(t *testing.T) {
	for _, upgrade := range []string{"websocket", guestproxy.TCPTunnelUpgradeProtocol} {
		t.Run(upgrade, func(t *testing.T) {
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, rw, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_, err = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n%s: %s\r\n\r\n", upgrade, guestproxy.HeaderTCPTunnelVersion, guestproxy.TCPTunnelProtocolVersion)
				if err == nil {
					err = rw.Flush()
				}
				if err == nil {
					_, _ = io.Copy(conn, rw.Reader)
				}
			}))
			defer origin.Close()
			h := instrumentedGatewayHandler(t, origin.URL+"/relay")
			done := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				h.ServeHTTP(w, r)
			}))
			defer server.Close()
			conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 3*time.Second)
			must(t, err)
			defer conn.Close()
			must(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
			_, err = fmt.Fprintf(conn, "GET /echo HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: %s\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n%s: %s\r\nE2b-Sandbox-Id: sandbox\r\nE2b-Sandbox-Port: 8080\r\nX-Access-Token: %s\r\n\r\n", upgrade, base64.StdEncoding.EncodeToString([]byte("the sample nonce")), guestproxy.HeaderTCPTunnelVersion, guestproxy.TCPTunnelProtocolVersion, strings.Repeat("t", 48))
			must(t, err)
			reader := bufio.NewReader(conn)
			res, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
			must(t, err)
			defer res.Body.Close()
			if res.StatusCode != http.StatusSwitchingProtocols || res.Header.Get("Upgrade") != upgrade {
				t.Fatalf("upgrade changed: %s %v", res.Status, res.Header)
			}
			const websocket = `cellglen_gateway_active_websocket_connections`
			const tcp = `cellglen_gateway_active_tcp_tunnels{transport="http_upgrade"}`
			active, inactive := websocket, tcp
			if upgrade == guestproxy.TCPTunnelUpgradeProtocol {
				active, inactive = tcp, websocket
			}
			body := gatewayMetricsText(t, h.metrics)
			requireGatewaySample(t, body, active, "1")
			requireGatewaySample(t, body, inactive, "0")
			const payload = "\x00\xffhello\r\n"
			_, err = io.WriteString(conn, payload)
			must(t, err)
			var echoed [len(payload)]byte
			_, err = io.ReadFull(reader, echoed[:])
			must(t, err)
			if string(echoed[:]) != payload {
				t.Fatal("upgrade corrupted the payload")
			}
			must(t, conn.Close())
			waitStreamHandler(t, done)
			body = gatewayMetricsText(t, h.metrics)
			requireGatewaySample(t, body, active, "0")
			requireGatewaySample(t, body, `cellglen_gateway_http_requests_total{method="GET",status_class="1xx"}`, "1")
		})
	}
}

func TestGatewayMetricsRejectedHTTPUpgrade(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", guestproxy.TCPTunnelUpgradeProtocol)
		// A missing tunnel version must not register an active connection.
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))
	defer origin.Close()
	h := instrumentedGatewayHandler(t, origin.URL+"/relay")
	// The HTTP/1 proxy needs native full-duplex control before contacting
	// the upstream. ResponseRecorder cannot exercise that handshake.
	server := httptest.NewServer(h)
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	r := dataRequest(t, t.Context(), http.MethodGet, server.URL+"/echo", "sandbox")
	r.Header.Set("E2b-Sandbox-Port", "8080")
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", guestproxy.TCPTunnelUpgradeProtocol)
	r.Header.Set(guestproxy.HeaderTCPTunnelVersion, guestproxy.TCPTunnelProtocolVersion)
	res, err := client.Do(r)
	must(t, err)
	res.Body.Close()
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("invalid upstream upgrade returned %d", res.StatusCode)
	}
	server.Close() // Join the handler's deferred metric updates before scraping.
	body := gatewayMetricsText(t, h.metrics)
	requireGatewaySample(t, body, `cellglen_gateway_active_tcp_tunnels{transport="http_upgrade"}`, "0")
	requireGatewaySample(t, body, `cellglen_gateway_http_requests_total{method="GET",status_class="5xx"}`, "1")
	requireGatewaySample(t, body, `cellglen_gateway_upstream_forward_errors_total{transport="http_upgrade"}`, "1")
}

func instrumentedGatewayHandler(t *testing.T, rawURL string) Handler {
	t.Helper()
	target, err := url.Parse(rawURL)
	must(t, err)
	transport := &http.Transport{Proxy: nil}
	t.Cleanup(transport.CloseIdleConnections)
	h := NewHandler(func(string) (DataTarget, error) {
		return forwardingOrigin{target: *target, transport: transport}, nil
	})
	h.metrics = &GatewayMetrics{}
	return h
}

func gatewayMetricsText(t *testing.T, metrics *GatewayMetrics) string {
	t.Helper()
	var body strings.Builder
	must(t, metrics.WritePrometheus(&body))
	return body.String()
}

func requireGatewaySample(t *testing.T, text, sample, want string) {
	t.Helper()
	for line := range strings.SplitSeq(text, "\n") {
		name, got, _ := strings.Cut(line, " ")
		if name == sample {
			if got != want {
				t.Fatalf("%s = %s, want %s", sample, got, want)
			}
			return
		}
	}
	t.Fatalf("missing metric %s", sample)
}
