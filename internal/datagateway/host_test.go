package datagateway

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"golang.org/x/net/websocket"
)

func TestHostRoutingGatewayConfig(t *testing.T) {
	cfg, _, _ := gatewayConfig(t)
	cfg.SandboxDomain = "Apps.Example"
	cfg.PublicAppPorts = []int{8443, 8080}
	cfg.AllowedWebSocketOrigins = []string{"http://localhost:3000", "https://client.example"}
	normalized, err := NormalizeConfigFields(cfg)
	if err != nil || normalized.SandboxDomain != "apps.example" || !slices.Equal(normalized.PublicAppPorts, []int{8080, 8443}) {
		t.Fatalf("bad policy: %v %v", normalized.PublicAppPorts, err)
	}
	for _, ports := range [][]int{{core.EnvdPort}, {0}, {65536}, {8080, 8080}} {
		cfg.PublicAppPorts = ports
		if _, err := NormalizeConfigFields(cfg); err == nil {
			t.Errorf("accepted public ports %v", ports)
		}
	}
	cfg.PublicAppPorts = nil
	for _, origin := range []string{"", "*", "wss://app.example", "https://", "https://user@app.example", "http://app.example:65536", "https://app.example/", "https://app.example/path", "https://app.example?q", "https://app.example#fragment"} {
		cfg.AllowedWebSocketOrigins = []string{"https://client.example", origin}
		if _, err := NormalizeConfigFields(cfg); err == nil {
			t.Errorf("accepted WebSocket origin %q", origin)
		}
	}
	cfg.AllowedWebSocketOrigins = nil
	cfg.SandboxDomain = "https://apps.example"
	if _, err := NormalizeConfigFields(cfg); err == nil {
		t.Fatal("accepted URL as domain")
	}
}

func TestStandaloneHostHealthDispatch(t *testing.T) {
	cfg, ca, nodeFiles := gatewayConfig(t)
	cfg.SandboxDomain = "Apps.Example"
	cfg.PublicAppPorts = []int{8080}
	id, err := core.NewExecutionID(core.ExecutionRouteTag(cfg.Nodes[0].ID, cfg.Nodes[0].Incarnation, cfg.ClusterID), false)
	must(t, err)
	var calls atomic.Int32
	relay := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/v1/executions/"+id+"/healthz" || r.Header.Get("E2b-Sandbox-Id") != id || r.Header.Get("E2b-Sandbox-Port") != "8080" || r.Header.Get(nodeagent.HeaderPublicApp) != "1" || r.Header.Values("X-Access-Token") != nil {
			http.Error(w, "wrong private relay protocol", 400)
			return
		}
		publicHost := "8080-" + id + ".Apps.Example.:443"
		for name, want := range map[string]string{
			nodeagent.HeaderPublicHost: publicHost,
			"X-Forwarded-Host":         publicHost,
			"X-Forwarded-For":          "127.0.0.1",
			"X-Forwarded-Proto":        "https",
		} {
			if got := r.Header.Values(name); !slices.Equal(got, []string{want}) {
				t.Errorf("relay %s = %q, want exactly %q", name, got, want)
			}
		}
		for _, name := range []string{"Forwarded", "X-Forwarded-Port"} {
			if got := r.Header.Values(name); len(got) != 0 {
				t.Errorf("untrusted %s reached relay: %q", name, got)
			}
		}
		w.WriteHeader(202)
	}))
	relay.TLS, err = nodeagent.ServerTLS(nodeFiles)
	must(t, err)
	relay.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	relay.StartTLS()
	defer relay.Close()
	cfg.Nodes[0].URL = relay.URL
	client, base := startGateway(t, cfg, ca)
	for host, want := range map[string]int{"apps.example": 204, "8080-" + id + ".Apps.Example.:443": 202, "8081-" + id + ".apps.example": 401} {
		r, err := http.NewRequest("GET", base+"/healthz", nil)
		must(t, err)
		r.Host = host
		r.Header.Set(nodeagent.HeaderPublicApp, "1")
		r.Header.Add(nodeagent.HeaderPublicHost, "fake.example")
		r.Header.Add(nodeagent.HeaderPublicHost, "alternate.example")
		r.Header.Add("X-Forwarded-For", "192.0.2.9")
		r.Header.Add("X-Forwarded-For", "198.51.100.2")
		r.Header.Set("X-Forwarded-Host", "fake.example")
		r.Header.Set("X-Forwarded-Proto", "http")
		r.Header.Set("X-Forwarded-Port", "80")
		r.Header.Set("Forwarded", "for=192.0.2.9;proto=http")
		res, err := client.Do(r)
		must(t, err)
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%s: got %d, want %d", host, res.StatusCode, want)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("relay calls = %d", calls.Load())
	}
}

func TestStandaloneWebSocketOrigins(t *testing.T) {
	cfg, ca, nodeFiles := gatewayConfig(t)
	const allowed = "https://client.example"
	cfg.AllowedWebSocketOrigins = []string{allowed}
	id, err := core.NewExecutionID(core.ExecutionRouteTag(cfg.Nodes[0].ID, cfg.Nodes[0].Incarnation, cfg.ClusterID), false)
	must(t, err)
	relay := httptest.NewUnstartedServer(websocket.Handler(func(ws *websocket.Conn) {
		if got := ws.Request().Header.Get("Origin"); got != allowed {
			t.Errorf("forwarded Origin = %q", got)
		}
	}))
	relay.TLS, err = nodeagent.ServerTLS(nodeFiles)
	must(t, err)
	relay.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	relay.StartTLS()
	defer relay.Close()
	cfg.Nodes[0].URL = relay.URL
	client, base := startGateway(t, cfg, ca)
	cfg.AllowedWebSocketOrigins[0] = "https://other.example"
	for origin, want := range map[string]int{allowed: 101, "https://other.example": 403, "http://client.example": 403} {
		r := dataRequest(t, t.Context(), "GET", base+"/echo", id)
		r.Header.Set("E2b-Sandbox-Port", "8080")
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", "websocket")
		r.Header.Set("Sec-WebSocket-Version", "13")
		r.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("the sample nonce")))
		r.Header.Set("Origin", origin)
		res, err := client.Do(r)
		must(t, err)
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("Origin %q: got %d, want %d", origin, res.StatusCode, want)
		}
	}
}

func hostHandler(t *testing.T, guest http.Handler, public ...int) *httptest.Server {
	t.Helper()
	backend := httptest.NewServer(guest)
	t.Cleanup(backend.Close)
	u, err := url.Parse(backend.URL)
	must(t, err)
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	h := NewHandlerWithOptions(func(id string) (DataTarget, error) {
		if id != "Sb-X" {
			t.Errorf("wrong selection %q", id)
		}
		return forwardingOrigin{target: *u, transport: transport}, nil
	}, HandlerOptions{SandboxDomain: "Apps.Example", PublicAppPorts: public})
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}

func TestHandlerHostPublicAndSignedFileForwarding(t *testing.T) {
	const token = "current-token"
	q := url.Values{"path": {"/tmp/file +"}, "signature": {guestproxy.SignFileV1(token, "/tmp/file +", "read", "", "")}}
	var calls atomic.Int32
	guest := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Values("X-Access-Token") != nil || r.Header.Values(nodeagent.HeaderPublicApp) != nil || r.URL.Path == "/files" && r.URL.RawQuery != q.Encode() {
			t.Error("credentials leaked or signed file query changed")
		}
		w.WriteHeader(202)
	})
	private := hostHandler(t, guest)
	public := hostHandler(t, guest, 8080)
	for _, tc := range []struct {
		s                 *httptest.Server
		port, path, token string
		want              int
	}{
		{private, "8080", "/app", "", 401},
		{private, "8080", "/app", token, 202},
		{public, "8080", "/app", "", 202},
		{public, "8081", "/app", "", 401},
		{public, "49983", "/files", "", 401},
		{private, "49983", "/files?" + q.Encode(), "", 202},
	} {
		r, err := http.NewRequest("GET", tc.s.URL+tc.path, nil)
		must(t, err)
		r.Host = tc.port + "-Sb-X.apps.example"
		r.Header.Set(nodeagent.HeaderPublicApp, "1")
		if tc.token != "" {
			r.Header.Set("X-Access-Token", tc.token)
		}
		res, err := tc.s.Client().Do(r)
		must(t, err)
		res.Body.Close()
		if res.StatusCode != tc.want {
			t.Errorf("%s: got %d, want %d", r.Host, res.StatusCode, tc.want)
		}
	}
	if calls.Load() != 3 {
		t.Fatalf("guest calls = %d", calls.Load())
	}
}

func TestHandlerWebSocketRFC6455(t *testing.T) {
	t.Parallel()
	guest := websocket.Handler(func(ws *websocket.Conn) {
		r := ws.Request()
		for _, name := range []string{"X-API-KEY", nodeagent.HeaderNodeID, nodeagent.HeaderPublicApp, "X-CellGlen-Other", "E2b-Sandbox-Id", "E2b-Sandbox-Port", "X-Access-Token"} {
			if r.Header.Values(name) != nil {
				t.Errorf("private header %s reached websocket", name)
			}
		}
		if r.RequestURI != "/echo%2Ftest?x=a%2Fb" || r.Header.Get("Authorization") != "Bearer app" {
			t.Error("websocket path or app credentials changed")
		}
		if err := websocket.Message.Send(ws, "hello"); err != nil {
			t.Error(err)
			return
		}
		for range 2 {
			var msg string
			if err := websocket.Message.Receive(ws, &msg); err != nil {
				t.Error(err)
				return
			}
			if err := websocket.Message.Send(ws, msg); err != nil {
				t.Error(err)
				return
			}
		}
	})
	s := hostHandler(t, guest)
	conn, err := net.DialTimeout("tcp", s.Listener.Addr().String(), 3*time.Second)
	must(t, err)
	defer conn.Close()
	must(t, conn.SetDeadline(time.Now().Add(20*time.Second)))
	_, err = io.WriteString(conn, "GET /echo%2Ftest?x=a%2Fb HTTP/1.1\r\nHost: 8080-Sb-X.apps.example\r\n"+
		"Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "+base64.StdEncoding.EncodeToString([]byte("the sample nonce"))+"\r\nOrigin: http://8080-sb-x.apps.example\r\n"+
		"E2b-Sandbox-Id: Sb-X\r\nE2b-Sandbox-Port: 8080\r\nX-Access-Token: private\r\nX-API-KEY: private\r\nX-CellGlen-Node-ID: forged\r\nX-CellGlen-Public-App: 1\r\nX-CellGlen-Other: private\r\nAuthorization: Bearer app\r\n\r\n")
	must(t, err)
	reader := bufio.NewReader(conn)
	res, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
	must(t, err)
	defer res.Body.Close()
	if res.StatusCode != 101 || !strings.EqualFold(res.Header.Get("Upgrade"), "websocket") || res.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("bad upgrade: %s %v", res.Status, res.Header)
	}
	// Check a server-initiated frame and two independently masked client frames.
	for i, text := range []string{"hello", "one", "another frame"} {
		if i == 2 {
			time.Sleep(10*time.Second + 100*time.Millisecond)
		}
		if i > 0 {
			frame := []byte{0x81, 0x80 | byte(len(text)), 3, 5, 7, byte(i)}
			for n := range len(text) {
				frame = append(frame, text[n]^frame[2+n%4])
			}
			_, err = conn.Write(frame)
			must(t, err)
		}
		got := make([]byte, len(text)+2)
		_, err = io.ReadFull(reader, got)
		must(t, err)
		if got[0] != 0x81 || got[1] != byte(len(text)) || string(got[2:]) != text {
			t.Fatalf("unexpected frame %x", got)
		}
	}
}

func TestHandlerRejectsUnexpectedUpgrade(t *testing.T) {
	for _, upgrade := range []bool{false, true} {
		s := hostHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			proto := "websocket"
			if upgrade {
				proto = "h2c"
			}
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", proto)
			w.WriteHeader(101)
		}))
		r, err := http.NewRequest("GET", s.URL+"/", nil)
		must(t, err)
		r.Host = "8080-Sb-X.apps.example"
		r.Header.Set("X-Access-Token", "private")
		if upgrade {
			r.Header.Set("Connection", "upgrade")
			r.Header.Set("Upgrade", "websocket")
			r.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("the sample nonce")))
			r.Header.Set("Sec-WebSocket-Version", "13")
			r.ProtoMajor = 2
			w := httptest.NewRecorder()
			s.Config.Handler.ServeHTTP(w, r)
			if w.Code != 426 {
				t.Fatalf("HTTP/2 upgrade status %d", w.Code)
			}
			r.ProtoMajor = 1
			cross := r.Clone(t.Context())
			cross.Header.Set("Origin", "https://client.example")
			cross.Header.Set("X-Cellglen-Websocket-Origin", "https://client.example")
			res, err := s.Client().Do(cross)
			must(t, err)
			res.Body.Close()
			if res.StatusCode != http.StatusForbidden {
				t.Fatalf("cross-origin upgrade status %d", res.StatusCode)
			}
		}
		res, err := s.Client().Do(r)
		must(t, err)
		res.Body.Close()
		if res.StatusCode != 502 {
			t.Errorf("upgrade=%v: unexpected 101 passed through: %s", upgrade, res.Status)
		}
	}
}
