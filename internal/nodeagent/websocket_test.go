package nodeagent_test

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"golang.org/x/net/websocket"
)

func appStreamGateway(t *testing.T, f nodeagent.StreamHTTPFixtureTest, mode string) *httptest.Server {
	t.Helper()
	var target datagateway.DataTarget = f.Service
	if mode == "gateway" {
		client, err := nodeagent.NewDataClient(nodeagent.DataClientConfig{
			NodeID: f.NodeID, Incarnation: f.Incarnation, ClusterID: f.ClusterID,
			NodeIdentity: f.NodeID, GatewayIdentity: "stream-gateway", URL: f.NodeURL, Generation: 1, TLS: f.GatewayTLS,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		target = client
	}
	// Deliberately broader than the node's opt-in. Neither the public handler
	// nor a trusted relay may grant public access to private port 8081.
	h := datagateway.NewHandlerWithOptions(func(string) (datagateway.DataTarget, error) { return target, nil }, datagateway.HandlerOptions{SandboxDomain: "apps.test", PublicAppPorts: []int{8080, 8081}})
	gateway := httptest.NewServer(h)
	t.Cleanup(gateway.Close)
	return gateway
}

func TestNodeWebSocketLifecycle(t *testing.T) {
	for _, tc := range []struct {
		mode, action string
		ttl          int
	}{
		{"local", "remove", 60}, {"local", "expiry", 1}, {"gateway", "remove", 60}, {"controller", "remove", 60},
	} {
		t.Run(tc.mode+"/"+tc.action, func(t *testing.T) {
			disconnected := make(chan struct{})
			app := websocket.Handler(func(ws *websocket.Conn) {
				defer close(disconnected)
				r := ws.Request()
				for _, key := range []string{"X-Access-Token", "E2b-Sandbox-Id", "E2b-Sandbox-Port", nodeagent.HeaderNodeID, nodeagent.HeaderPublicApp, nodeagent.HeaderPublicHost, "Forwarded", "X-API-KEY"} {
					if r.Header.Values(key) != nil {
						t.Errorf("private app header: %s", key)
					}
				}
				originHost, ok := strings.CutSuffix(strings.TrimPrefix(r.Header.Get("Origin"), "http://"), ":8443")
				if !ok || r.Host != originHost || r.Header.Get("X-Forwarded-Host") != originHost ||
					r.Header.Get("X-Forwarded-For") != "127.0.0.1" || r.Header.Get("X-Forwarded-Proto") != "http" {
					t.Errorf("websocket forwarding changed public authority: Host %q, Origin %q, forwarded Host %q, peer %q, scheme %q",
						r.Host, r.Header.Get("Origin"), r.Header.Get("X-Forwarded-Host"), r.Header.Get("X-Forwarded-For"), r.Header.Get("X-Forwarded-Proto"))
				}
				for {
					var msg []byte
					if websocket.Message.Receive(ws, &msg) != nil || websocket.Message.Send(ws, msg) != nil {
						return
					}
				}
			})
			f := nodeagent.NewAppStreamFixtureTest(t, app, tc.mode, tc.ttl)
			gateway := appStreamGateway(t, f, tc.mode)
			conn, err := net.DialTimeout("tcp", gateway.Listener.Addr().String(), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			host := "8080-" + f.Instance.ID + ".apps.test"
			cfg, err := websocket.NewConfig("ws://"+host+"/echo", "http://"+host+":8443")
			if err != nil {
				t.Fatal(err)
			}
			cfg.Header.Set(nodeagent.HeaderPublicHost, "fake.example")
			cfg.Header.Set("X-Forwarded-Host", "fake.example")
			cfg.Header.Set("X-Forwarded-For", "192.0.2.9")
			cfg.Header.Set("X-Forwarded-Proto", "https")
			cfg.Header.Set("Forwarded", "for=192.0.2.9;proto=https")
			if tc.mode != "gateway" {
				cfg.Header.Set("X-Access-Token", f.Instance.AccessToken)
			}
			ws, err := websocket.NewClient(cfg, conn)
			if err != nil {
				t.Fatal(err)
			}
			defer ws.Close()
			for _, msg := range []string{"first", strings.Repeat("xyz", 8192)} {
				if err := websocket.Message.Send(ws, []byte(msg)); err != nil {
					t.Fatal(err)
				}
				var reply []byte
				if err := websocket.Message.Receive(ws, &reply); err != nil || string(reply) != msg {
					t.Fatalf("websocket echo: %d bytes, %v", len(reply), err)
				}
			}
			if nodeagent.OutstandingDataStreamsTest(f.Agent) != 1 || !time.Now().Before(f.Instance.ExpiresAt) {
				t.Fatal("open websocket did not retain a live forwarding permit")
			}
			if tc.action == "remove" {
				if err := f.Service.Remove(t.Context(), f.Instance.ID); err != nil {
					t.Fatal(err)
				}
			}
			until := time.Now().Add(2 * time.Second)
			if tc.action == "expiry" {
				until = f.Instance.ExpiresAt.Add(2 * time.Second)
			}
			conn.SetReadDeadline(until)
			var msg []byte
			err = websocket.Message.Receive(ws, &msg)
			var netErr net.Error
			if err == nil || errors.As(err, &netErr) && netErr.Timeout() {
				t.Fatalf("websocket survived %s: %v", tc.action, err)
			}
			if tc.action == "expiry" && time.Now().Before(f.Instance.ExpiresAt) {
				t.Fatal("premature lease revocation")
			}
			select {
			case <-disconnected:
			case <-time.After(time.Until(until)):
				t.Fatal("guest socket survived revocation")
			}
			for nodeagent.OutstandingDataStreamsTest(f.Agent) != 0 {
				if time.Now().After(until) {
					t.Fatal("revoked websocket leaked a forwarding permit")
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
}

// The pipe blocks on exactly one write: either the 101 itself or the first
// frame after the client has consumed the handshake.
type stalledWebSocket struct {
	net.Conn
	stallHandshake               bool
	writing, writeDone, readDone chan struct{}
}

func (c *stalledWebSocket) Write(p []byte) (int, error) {
	if bytes.HasPrefix(p, []byte("HTTP/1.1 101 ")) != c.stallHandshake {
		return c.Conn.Write(p)
	}
	close(c.writing)
	defer close(c.writeDone)
	return c.Conn.Write(p)
}

func (c *stalledWebSocket) Read(p []byte) (int, error) {
	defer close(c.readDone)
	return c.Conn.Read(p)
}

type webSocketPipeWriter struct {
	*httptest.ResponseRecorder
	downstream net.Conn
	rw         *bufio.ReadWriter
}

func (*webSocketPipeWriter) EnableFullDuplex() error { return nil }

func (w *webSocketPipeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.downstream, w.rw, nil
}

func TestWebSocketHijackBuffers(t *testing.T) {
	for _, mode := range []string{"nil", "buffered"} {
		t.Run(mode, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			server.SetDeadline(time.Now().Add(2 * time.Second))
			w := &webSocketPipeWriter{ResponseRecorder: httptest.NewRecorder(), downstream: server}
			want := "handshake"
			if mode == "buffered" {
				w.rw = bufio.NewReadWriter(bufio.NewReader(io.MultiReader(strings.NewReader("input"), server)), bufio.NewWriterSize(server, 512))
				if _, err := w.rw.Peek(5); err != nil {
					t.Fatal(err)
				}
				if _, err := w.rw.WriteString("prefix"); err != nil {
					t.Fatal(err)
				}
				want = "prefix" + want
			}
			received := make(chan string, 1)
			go func() {
				data, _ := io.ReadAll(client)
				received <- string(data)
			}()
			req := httptest.NewRequest("GET", "/", nil)
			req.Header.Set("Upgrade", "websocket")
			req, finish := guestproxy.BindStreamIO(w, req)
			defer finish()
			conn, rw, err := http.NewResponseController(guestproxy.BindUpgradeWriter(req.Context(), w)).Hijack()
			if err != nil || rw == nil || rw.Reader == nil || rw.Writer == nil {
				t.Fatalf("incomplete hijack: %v", err)
			}
			if mode == "buffered" {
				if rw.Writer.Size() != 512 {
					t.Fatalf("changed writer size: %d", rw.Writer.Size())
				}
				var input [5]byte
				if _, err := io.ReadFull(conn, input[:]); err != nil || string(input[:]) != "input" {
					t.Fatalf("lost buffered client input: %q, %v", input, err)
				}
			}
			if _, err := rw.WriteString("handshake"); err != nil {
				t.Fatal(err)
			}
			if err := rw.Flush(); err != nil {
				t.Fatal(err)
			}
			conn.Close()
			if got := <-received; got != want {
				t.Fatalf("hijacked output %q, want %q", got, want)
			}
		})
	}
}

func TestWebSocketRevocationInterruptsStalledDownstream(t *testing.T) {
	testWebSocketRevocationInterruptsWrite(t, false)
}

func TestWebSocketRevocationInterruptsStalledHandshake(t *testing.T) {
	testWebSocketRevocationInterruptsWrite(t, true)
}

func testWebSocketRevocationInterruptsWrite(t *testing.T, stallHandshake bool) {
	t.Helper()
	guestDone := make(chan struct{})
	f := nodeagent.NewAppStreamFixtureTest(t, websocket.Handler(func(ws *websocket.Conn) {
		defer close(guestDone)
		if !stallHandshake {
			if err := websocket.Message.Send(ws, "unread"); err != nil {
				t.Error(err)
				return
			}
		}
		_, _ = io.Copy(io.Discard, ws)
	}), "gateway", 60)
	gateway := appStreamGateway(t, f, "gateway")
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	c := &stalledWebSocket{
		Conn: server, stallHandshake: stallHandshake,
		writing: make(chan struct{}), writeDone: make(chan struct{}), readDone: make(chan struct{}),
	}
	w := &webSocketPipeWriter{httptest.NewRecorder(), c, bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))}
	r := httptest.NewRequest("GET", "http://8080-"+f.Instance.ID+".apps.test/stream", nil)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Sec-WebSocket-Version", "13")
	r.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("the sample nonce")))
	r.Header.Set("Origin", "http://"+r.Host)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if v := recover(); v != nil && v != http.ErrAbortHandler {
				t.Errorf("gateway panic: %v", v)
			}
		}()
		gateway.Config.Handler.ServeHTTP(w, r)
	}()
	if !stallHandshake {
		res, err := http.ReadResponse(bufio.NewReader(client), r)
		if err != nil || res.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("websocket handshake: %v, %v", res, err)
		}
		defer res.Body.Close()
	}
	select {
	case <-c.writing:
	case <-time.After(2 * time.Second):
		t.Fatal("gateway never reached the stalled downstream write")
	}
	select {
	case <-c.writeDone:
		t.Fatal("downstream write returned before revocation")
	default:
	}
	if err := f.Service.Remove(t.Context(), f.Instance.ID); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(2 * time.Second)
	stops := map[string]<-chan struct{}{"gateway": done, "download": c.writeDone, "guest": guestDone}
	if !stallHandshake {
		stops["upload"] = c.readDone // The copiers start only after Flush returns.
	}
	for side, stopped := range stops {
		select {
		case <-stopped:
		case <-time.After(time.Until(until)):
			t.Fatalf("%s still blocked after revocation", side)
		}
	}
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("downstream socket not closed: %v", err)
	}
}

func TestPublicAppRequiresNodeOptInAndDeclaration(t *testing.T) {
	for _, mode := range []string{"local", "gateway"} {
		t.Run(mode, func(t *testing.T) {
			f := nodeagent.NewAppStreamFixtureTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Values(nodeagent.HeaderPublicApp) != nil || r.Header.Values("X-Access-Token") != nil {
					t.Error("private header at guest")
				}
				io.WriteString(w, "app")
			}), mode, 60)
			gateway := appStreamGateway(t, f, mode)
			for _, tc := range []struct {
				port, token string
				want        int
			}{
				{"8080", "", 200}, {"8080", strings.Repeat("x", 48), 401}, {"8081", "", 401}, {"8090", f.Instance.AccessToken, 403}, {"49983", "", 401},
			} {
				r, err := http.NewRequest("GET", gateway.URL+"/health", nil)
				if err != nil {
					t.Fatal(err)
				}
				r.Host = tc.port + "-" + f.Instance.ID + ".apps.test"
				r.Header.Set(nodeagent.HeaderPublicApp, "1")
				if tc.token != "" {
					r.Header.Set("X-Access-Token", tc.token)
				}
				if tc.port == "8090" {
					r.Header.Set("Connection", "Upgrade")
					r.Header.Set("Upgrade", "websocket")
					r.Header.Set("Sec-WebSocket-Version", "13")
					r.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("the sample nonce")))
				}
				res, err := gateway.Client().Do(r)
				if err != nil {
					t.Fatal(err)
				}
				data, err := io.ReadAll(res.Body)
				res.Body.Close()
				if err != nil || res.StatusCode != tc.want || tc.want == 200 && string(data) != "app" {
					t.Errorf("port %s: status %d want %d; %v", tc.port, res.StatusCode, tc.want, err)
				}
			}
		})
	}
}
