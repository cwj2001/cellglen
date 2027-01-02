package nodeagent_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"golang.org/x/net/websocket"
)

const trafficTokenGatewayDomain = "apps.example"

func newTrafficTokenIngress(t *testing.T, f nodeagent.StreamHTTPFixtureTest, mode string) http.Handler {
	t.Helper()
	if mode == "local" {
		return datagateway.NewHandlerWithOptions(func(string) (datagateway.DataTarget, error) {
			return f.Agent, nil
		}, datagateway.HandlerOptions{SandboxDomain: trafficTokenGatewayDomain, PublicAppPorts: []int{8080}, AllowScopedPortCookie: true})
	}
	gateway, err := datagateway.New(datagateway.Config{
		Listen: ":0", ClusterID: f.ClusterID, GatewayIdentity: "stream-gateway", TLS: f.GatewayTLS,
		PublicTLS:     datagateway.PublicTLS{CertFile: f.GatewayTLS.CertFile, KeyFile: f.GatewayTLS.KeyFile},
		Nodes:         []datagateway.Node{{ID: f.NodeID, Incarnation: f.Incarnation, Identity: f.NodeID, URL: f.NodeURL}},
		SandboxDomain: trafficTokenGatewayDomain, PublicAppPorts: []int{8080}, AllowScopedPortCookie: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { gateway.Close() })
	return gateway
}

func TestTrafficTokenThroughExecutionNode(t *testing.T) {
	const appPort = 8080
	for _, mode := range []string{"local", "gateway"} {
		t.Run(mode, func(t *testing.T) {
			var guestCalls atomic.Int32
			guest := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				guestCalls.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != `{"code":"print(1)"}` || r.URL.Path != "/execute" {
					t.Error("request body or path was not relayed to the app")
				}
				for _, fields := range []http.Header{r.Header, r.Trailer} {
					for key := range fields {
						if strings.EqualFold(key, guestproxy.HeaderTrafficAccessToken) || strings.EqualFold(key, "X-Access-Token") {
							t.Error("app received a private credential")
						}
					}
				}
				w.WriteHeader(http.StatusAccepted)
			})
			fixture := nodeagent.NewAppStreamFixtureTest(t, guest, mode, 60)
			i := fixture.Instance
			ingress := newTrafficTokenIngress(t, fixture, mode)
			traffic := guestproxy.DeriveTrafficAccessToken(i.AccessToken, i.ID)
			badTraffic := guestproxy.DeriveTrafficAccessToken(i.AccessToken, "different-sandbox")
			badMaster := strings.Repeat("0", len(i.AccessToken))
			cookie, err := guestproxy.MintScopedPortToken(i.AccessToken, i.ID, appPort, time.Now().Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name, traffic, master string
				port, want            int
			}{
				{"traffic only", traffic, "", appPort, 202},
				{"dual auth", traffic, i.AccessToken, appPort, 202},
				{"bad traffic cannot use cookie or public port", badTraffic, "", appPort, 401},
				{"bad traffic cannot use valid master", badTraffic, i.AccessToken, appPort, 401},
				{"valid traffic cannot use bad master", traffic, badMaster, appPort, 401},
				{"short traffic cannot downgrade", "bad", i.AccessToken, appPort, 401},
				{"envd is isolated even with valid master", traffic, i.AccessToken, core.EnvdPort, 401},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					r := httptest.NewRequestWithContext(ctx, http.MethodPost,
						"https://"+strconv.Itoa(tc.port)+"-"+i.ID+"."+trafficTokenGatewayDomain+"/execute", strings.NewReader(`{"code":"print(1)"}`))
					// Model HTTP/2 ingress so the recorder need not implement HTTP/1 full duplex.
					r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0
					r.ContentLength = -1
					r.Header.Set(guestproxy.HeaderTrafficAccessToken, tc.traffic)
					r.Trailer = http.Header{"e2b-traffic-access-token": {"untrusted-trailer"}, "X-Access-Token": {"untrusted-trailer"}}
					r.AddCookie((guestproxy.InspectOptions{}).NewScopedPortCookie(cookie))
					if tc.master != "" {
						r.Header.Set("X-Access-Token", tc.master)
					}
					w := httptest.NewRecorder()
					ingress.ServeHTTP(w, r)
					if w.Code != tc.want {
						t.Fatalf("HTTP status = %d, want %d", w.Code, tc.want)
					}
				})
			}
			if got := guestCalls.Load(); got != 2 {
				t.Fatalf("guest received %d requests, want the two authorized calls", got)
			}
		})
	}
}

func TestTrafficTokenThroughAppStreams(t *testing.T) {
	for _, mode := range []string{"local", "gateway"} {
		t.Run(mode, func(t *testing.T) {
			more := make(chan struct{})
			release := sync.OnceFunc(func() { close(more) })
			checkGuest := func(r *http.Request) {
				if r.Header.Values(guestproxy.HeaderTrafficAccessToken) != nil || r.Header.Values("X-Access-Token") != nil {
					t.Error("app received a private credential")
				}
			}
			app := http.NewServeMux()
			app.Handle("/echo", websocket.Handler(func(ws *websocket.Conn) {
				checkGuest(ws.Request())
				for {
					var msg string
					if websocket.Message.Receive(ws, &msg) != nil || websocket.Message.Send(ws, "echo: "+msg) != nil {
						return
					}
				}
			}))
			app.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
				checkGuest(r)
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, "data: first\n\n")
				w.(http.Flusher).Flush()
				select {
				case <-more:
					io.WriteString(w, "data: second\n\n")
					w.(http.Flusher).Flush()
				case <-r.Context().Done():
				}
			})
			f := nodeagent.NewAppStreamFixtureTest(t, app, mode, 60)
			server := httptest.NewServer(newTrafficTokenIngress(t, f, mode))
			t.Cleanup(server.Close)
			defer release()
			host := "8080-" + f.Instance.ID + "." + trafficTokenGatewayDomain
			token := guestproxy.DeriveTrafficAccessToken(f.Instance.AccessToken, f.Instance.ID)
			wrongToken := guestproxy.DeriveTrafficAccessToken(f.Instance.AccessToken, "different-sandbox")
			client := server.Client()
			client.Timeout = 5 * time.Second

			get := func(path, credential string, upgrade bool) *http.Response {
				t.Helper()
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Host = host
				req.Header.Set(guestproxy.HeaderTrafficAccessToken, credential)
				if upgrade {
					req.Header.Set("Connection", "Upgrade")
					req.Header.Set("Upgrade", "websocket")
					req.Header.Set("Origin", "http://"+host)
					req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("cellglen-ws-test")))
					req.Header.Set("Sec-WebSocket-Version", "13")
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				return resp
			}
			for _, path := range []string{"/echo", "/events"} {
				resp := get(path, wrongToken, path == "/echo")
				resp.Body.Close()
				if resp.StatusCode != http.StatusUnauthorized {
					t.Fatalf("%s accepted another sandbox's token: HTTP %d", path, resp.StatusCode)
				}
			}

			func() {
				conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 3*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				cfg, err := websocket.NewConfig("ws://"+host+"/echo", "http://"+host)
				if err != nil {
					t.Fatal(err)
				}
				cfg.Header.Set(guestproxy.HeaderTrafficAccessToken, token)
				ws, err := websocket.NewClient(cfg, conn)
				if err != nil {
					t.Fatal(err)
				}
				defer ws.Close()
				if err := websocket.Message.Send(ws, "over the proxy"); err != nil {
					t.Fatal(err)
				}
				var reply string
				if err := websocket.Message.Receive(ws, &reply); err != nil || reply != "echo: over the proxy" {
					t.Fatalf("WebSocket echo = %q, %v", reply, err)
				}
			}()

			resp := get("/events", token, false)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
				t.Fatalf("SSE response = %d, %q", resp.StatusCode, resp.Header.Get("Content-Type"))
			}
			events := bufio.NewReader(resp.Body)
			for _, want := range []string{"data: first", "data: second"} {
				got, err := events.ReadString('\n')
				if err != nil || got != want+"\n" {
					t.Fatalf("SSE event = %q, %v; want %q", got, err, want)
				}
				if end, err := events.ReadString('\n'); err != nil || end != "\n" {
					t.Fatalf("SSE event terminator = %q, %v", end, err)
				}
				// The guest cannot produce the second event or finish before
				// the first event has been delivered across the proxy.
				release()
			}
		})
	}
}
