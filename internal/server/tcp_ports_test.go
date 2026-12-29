package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestCreateTCPPorts(t *testing.T) {
	srv, _, key := newE2BCompatServer(t)
	for _, body := range []string{
		`{"tcpPorts":[0]}`, `{"tcpPorts":[49983]}`, `{"tcpPorts":[8080,8080]}`,
		`{"tcpPorts":[65536]}`, `{"tcpPorts":[-1]}`, `{"metadata":{"cellglen.tcpPorts":"[8080]"}}`,
	} {
		if resp, _ := doE2BReq(t, srv, key, "POST", "/v2/sandboxes", body); resp.StatusCode != 400 {
			t.Errorf("%s: got %d", body, resp.StatusCode)
		}
	}
}

func TestTCPMetadataPlacementRetry(t *testing.T) {
	metadata := map[string]string{"project": "demo"}
	first := tcpMetadata(metadata, "first", []uint16{8080})
	second := tcpMetadata(metadata, "second", []uint16{8080})
	if _, ok := metadata[guestproxy.TCPPortsMetadata]; ok || first[guestproxy.TCPPortsMetadata] != "first:[8080]" ||
		second[guestproxy.TCPPortsMetadata] != "second:[8080]" || second["project"] != "demo" {
		t.Fatalf("TCP grants leaked across placement attempts: request=%v first=%v second=%v", metadata, first, second)
	}
}

func TestCreateTCPPortsWithNodeSelector(t *testing.T) {
	d, nodes := capacityTestRouter(t, 2)
	for _, n := range nodes {
		n.service = &e2bCompatMockService{owner: n.info.Owner, instances: make(map[string]core.Instance), snapshots: make(map[string]core.Snapshot)}
	}
	capacityObserve(t, d, nodes[1], func(info *nodeagent.NodeInfo) {
		info.DynamicHTTPPorts = true
		info.HTTPPortPolicy = &nodeagent.HTTPPortPolicy{Mode: "any_app"}
	})
	srv := controlPlaneHTTP(t, d, Config{
		NodeLabels: map[string]map[string]string{"node-01": {"zone": "east"}},
		PhaseTrace: true,
	})
	const selector = `"nodeSelector":{"matchLabels":{"zone":"east"}}`
	resp, body := doE2BReq(t, srv, "test-key", "POST", "/v2/sandboxes", `{`+selector+`,"httpPorts":[3000],"tcpPorts":[6379,8080]}`)
	var created struct{ SandboxID string }
	if resp.StatusCode != 201 || json.Unmarshal(body, &created) != nil {
		t.Fatalf("create: %d %s", resp.StatusCode, body)
	}
	inst, err := nodes[1].service.Instance(t.Context(), created.SandboxID)
	if err != nil || inst.Metadata[guestproxy.TCPPortsMetadata] != created.SandboxID+`:[6379,8080]` {
		t.Fatalf("missing normalized TCP grant on selected node: %v", err)
	}

	resp, body = doE2BReq(t, srv, "test-key", "POST", "/sandboxes/"+created.SandboxID+"/snapshots", `{}`)
	var snap struct{ SnapshotID string }
	if resp.StatusCode != 201 || json.Unmarshal(body, &snap) != nil {
		t.Fatalf("capture: %d %s", resp.StatusCode, body)
	}
	restore := `{` + selector + `,"templateID":"` + snap.SnapshotID + `"`
	resp, body = doE2BReq(t, srv, "test-key", "POST", "/sandboxes", restore+`,"tcpPorts":[8080]}`)
	if resp.StatusCode != 400 || !strings.Contains(string(body), "cannot override tcpPorts") {
		t.Fatalf("restore with TCP override: %d %s", resp.StatusCode, body)
	}
	req, err := http.NewRequest("POST", srv.URL+"/sandboxes", strings.NewReader(restore+`}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-API-KEY", "test-key")
	req.Header.Set(phaseTraceHeader, "1")
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if trace := resp.Header.Get(phaseTraceHeader); resp.StatusCode != 201 || !strings.Contains(trace, `"create/node_restore"`) {
		t.Fatalf("restore: %d trace=%s", resp.StatusCode, trace)
	}
}

func TestControllerPlacesDynamicAppPorts(t *testing.T) {
	d, nodes := capacityTestRouter(t, 2)
	for _, n := range nodes {
		n.service = &e2bCompatMockService{owner: n.info.Owner, instances: make(map[string]core.Instance)}
	}
	capacityObserve(t, d, nodes[0], func(info *nodeagent.NodeInfo) {
		info.DynamicHTTPPorts = true
		info.HTTPPortPolicy = &nodeagent.HTTPPortPolicy{Mode: "allowlist"}
	})
	capacityObserve(t, d, nodes[1], func(info *nodeagent.NodeInfo) {
		info.DynamicHTTPPorts = true
		info.HTTPPortPolicy = &nodeagent.HTTPPortPolicy{Mode: "allowlist", Ports: []int{6379}, Ranges: []nodeagent.PortRange{{Min: 3000, Max: 3009}}}
	})
	srv := controlPlaneHTTP(t, d, Config{PlacementProfile: "capacity-v1"})
	for _, tc := range []struct {
		body string
		code int
	}{
		{`{"httpPorts":[3000],"tcpPorts":[6379]}`, 201},
		{`{"httpPorts":[6379],"tcpPorts":[3009]}`, 201},
		{`{"httpPorts":[3010],"tcpPorts":[6379]}`, 503},
		{`{"httpPorts":[3000],"tcpPorts":[6380]}`, 503},
		{`{"httpPorts":[49983]}`, 400},
		{`{"tcpPorts":[49983]}`, 400},
	} {
		resp, body := doE2BReq(t, srv, "test-key", "POST", "/v2/sandboxes", tc.body)
		if resp.StatusCode != tc.code {
			t.Fatalf("%s: status=%d, want %d: %s", tc.body, resp.StatusCode, tc.code, body)
		}
		if tc.code == 201 {
			var created struct{ SandboxID string }
			if err := json.Unmarshal(body, &created); err != nil {
				t.Fatal(err)
			}
			if _, err := nodes[1].service.Instance(t.Context(), created.SandboxID); err != nil {
				t.Fatalf("%s did not reach the node whose policy allows both declarations: %v", tc.body, err)
			}
		}
	}
}

func dialTCPTunnel(f *controllerHTTPFixture, remote bool, id string, port int, access string, want int) (*net.TCPConn, *bufio.Reader, error) {
	conn, err := net.DialTimeout("tcp", f.server.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		return nil, nil, err
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(conn, "GET /healthz HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: cellglen-tcp\r\nX-CellGlen-TCP-Version: 1\r\nContent-Length: 0\r\n")
	if remote {
		fmt.Fprintf(conn, "Host: %d-%s.apps.example\r\n", port, id)
	} else {
		fmt.Fprintf(conn, "Host: localhost\r\nE2b-Sandbox-Id: %s\r\nE2b-Sandbox-Port: %d\r\n", id, port)
	}
	if access != "" {
		fmt.Fprintf(conn, "X-Access-Token: %s\r\n", access)
	}
	fmt.Fprint(conn, "\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err == nil {
		if resp.StatusCode != want {
			err = fmt.Errorf("port %d: %s, want %d", port, resp.Status, want)
		} else if want == 101 {
			if resp.Header.Get("Upgrade") == guestproxy.TCPTunnelUpgradeProtocol && resp.Header.Get(guestproxy.HeaderTCPTunnelVersion) == "1" {
				return conn.(*net.TCPConn), br, nil
			}
			err = fmt.Errorf("port %d: invalid TCP handshake", port)
		}
		resp.Body.Close()
	}
	conn.Close()
	return nil, nil, err
}

func TestTCPTunnelAutoPauseWake(t *testing.T) {
	for _, remote := range []bool{false, true} {
		t.Run(fmt.Sprintf("remote=%t", remote), func(t *testing.T) {
			t.Parallel()
			backend, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			var guests sync.WaitGroup
			guests.Go(func() {
				for {
					conn, err := backend.Accept()
					if err != nil {
						return
					}
					guests.Go(func() {
						defer conn.Close()
						conn.SetDeadline(time.Now().Add(5 * time.Second))
						// Reply only after FIN: closing both directions would lose the echo.
						if data, err := io.ReadAll(conn); err == nil {
							conn.Write(data)
						}
					})
				}
			})
			t.Cleanup(func() {
				backend.Close()
				guests.Wait()
			})
			cfg, state := newJournalHTTPNode(t, "base", 5)
			engine := &autoPauseHTTPEngine{controllerStateEngine: state}
			cfg.HTTPPorts, cfg.PublicAppPorts = []int{8080, 8081}, []int{8080, 8081}
			cfg.PortMin = backend.Addr().(*net.TCPAddr).Port
			cfg.PortMax = cfg.PortMin + 2
			f := newJournalHTTPFixture(t, cfg, engine, remote, httptest.NewServer)

			for _, tc := range []struct {
				level, state string
				autoPause    bool
			}{
				{"idle", "hibernated", true},
				{"resident", "paused", true},
				{"hibernate", "hibernated", true},
				{"resident", "paused", false},
				{"hibernate", "hibernated", false},
			} {
				body := fmt.Sprintf(`{"autoPause":%t,"timeout":2,"tcpPorts":[8080]}`, tc.autoPause)
				created := f.request(f.public, "POST", "/v2/sandboxes", body, nil, 201)
				id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
				path := "/sandboxes/" + id
				if tc.level == "idle" {
					waitHTTPAutoPause(t, f, id, "hibernated")
				} else {
					f.request(f.public, "POST", "/v1"+path+"/suspend", `{"level":"`+tc.level+`","operationID":"manual"}`, nil, 200)
				}
				restores := engine.restores.Load()
				refuse := func(port int, access string, status int) {
					t.Helper()
					if _, _, err := dialTCPTunnel(f, remote, id, port, access, status); err != nil {
						t.Fatalf("%s: %v", tc.level, err)
					}
				}
				refuse(8080, "", 401)
				refuse(8080, strings.Repeat("x", len(token)), 401)
				refuse(8081, token, 403) // mapped for HTTP, not granted for TCP
				if !tc.autoPause {
					refuse(8080, token, 410)
				}
				info := f.request(f.public, "GET", path, "", nil, 200)
				var nativeState any
				if tc.state == "hibernated" {
					nativeState = tc.state
				}
				if info["state"] != "paused" || info["cellglenState"] != nativeState || engine.restores.Load() != restores {
					t.Fatalf("%s: refused traffic changed state to %v/%v, restores=%d", tc.level, info["state"], info["cellglenState"], engine.restores.Load())
				}
				if tc.autoPause {
					start := make(chan struct{})
					var wg sync.WaitGroup
					for n := range 8 {
						wg.Go(func() {
							<-start
							conn, br, err := dialTCPTunnel(f, remote, id, 8080, token, 101)
							if err != nil {
								t.Errorf("%s dial %d: %v", tc.level, n, err)
								return
							}
							defer conn.Close()
							payload := fmt.Sprintf("\x00\xffraw TCP %d\r\n", n)
							if _, err := io.WriteString(conn, payload); err != nil {
								t.Error(err)
								return
							}
							if err := conn.CloseWrite(); err != nil {
								t.Error(err)
								return
							}
							got, err := io.ReadAll(br)
							if err != nil || string(got) != payload {
								t.Errorf("%s echo %d after FIN: %q, %v", tc.level, n, got, err)
							}
						})
					}
					before := time.Now()
					close(start)
					wg.Wait()
					requireHTTPWakeLease(t, f, id, before, 2*time.Second)
					if tc.state == "hibernated" {
						restores++
					}
					if got := engine.restores.Load(); got != restores {
						t.Fatalf("%s: concurrent TCP wake caused %d total restores, want %d", tc.level, got, restores)
					}
				}
				f.request(f.public, "DELETE", path, "", nil, 204)
			}
		})
	}
}

func TestGatewayTCPTunnelLease(t *testing.T) {
	for _, tc := range []struct {
		action string
		remote bool
	}{{"kill", false}, {"pause", true}, {"expiry", false}, {"route", true}} {
		t.Run(tc.action, func(t *testing.T) {
			backend, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := backend.Accept()
				if err == nil {
					defer conn.Close()
					io.Copy(conn, conn)
				}
			}()
			cfg, engine := newJournalHTTPNode(t, "base", 5)
			cfg.HTTPPorts, cfg.PublicAppPorts = []int{8080, 8081}, []int{8080, 8081}
			cfg.PortMin = backend.Addr().(*net.TCPAddr).Port
			cfg.PortMax = cfg.PortMin + 2
			f := newJournalHTTPFixture(t, cfg, engine, tc.remote, httptest.NewServer)
			ttl := 60
			if tc.action == "expiry" {
				ttl = 1
			}
			created := f.request(f.public, "POST", "/v2/sandboxes", fmt.Sprintf(`{"timeout":%d,"tcpPorts":[9000,8080],"metadata":{"project":"demo"}}`, ttl), nil, 201)
			id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
			inst, err := f.app.owned(t.Context(), id)
			if err != nil || inst.Metadata[guestproxy.TCPPortsMetadata] != id+`:[8080,9000]` {
				t.Fatalf("missing normalized grant: %v", err)
			}
			info := f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
			if metadata := info["metadata"].(map[string]any); len(metadata) != 1 || metadata["project"] != "demo" {
				t.Fatalf("public metadata: %v", metadata)
			}
			// Exercise the same shared handler with a one-tunnel budget.
			h := datagateway.NewHandlerWithOptions(f.app.resolveDataTarget, datagateway.HandlerOptions{SandboxDomain: f.app.cfg.SandboxDomain, MaxConcurrentTCPTunnels: 1})
			f.app.dataHandler.Store(&h)
			open := func(port int, access string, want int) (net.Conn, *bufio.Reader) {
				t.Helper()
				conn, br, err := dialTCPTunnel(f, tc.remote, id, port, access, want)
				if err != nil {
					t.Fatal(err)
				}
				return conn, br
			}
			if tc.action == "kill" || tc.action == "pause" {
				open(8080, "", 401)
				open(8080, strings.Repeat("x", len(token)), 401)
				open(8081, token, 403)
				open(9000, token, 403) // opted in, but no guest mapping
				open(49983, token, 403)
			}
			conn, br := open(8080, token, 101)
			defer conn.Close()
			const payload = "\x00\xffraw TCP\r\n"
			if _, err := io.WriteString(conn, payload); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(br, got); err != nil || string(got) != payload {
				t.Fatalf("echo: %q %v", got, err)
			}
			switch tc.action {
			case "kill":
				open(8080, token, 503)
				f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
			case "pause":
				f.request(f.public, "POST", "/sandboxes/"+id+"/pause", "", nil, 204)
			case "route":
				n, err := f.app.router.resolve(id)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.app.router.install(&executionNode{config: n.config, info: n.info, service: n.service}); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := br.ReadByte(); err == nil || isTCPTimeout(err) {
				t.Fatalf("client survived revocation: %v", err)
			}
			if tc.action == "expiry" && time.Now().Before(inst.ExpiresAt) {
				t.Fatal("closed before lease deadline")
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("guest survived revocation")
			}
		})
	}
}

type stallTunnelHijackWriter struct {
	http.ResponseWriter
	t        *testing.T
	hijacked bool
}

func (w *stallTunnelHijackWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *stallTunnelHijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.hijacked = true
		time.Sleep(10*time.Second + 100*time.Millisecond)
	}
	return conn, rw, err
}

func (w *stallTunnelHijackWriter) WriteHeader(status int) {
	if w.hijacked {
		w.t.Errorf("wrote status %d after hijack", status)
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *stallTunnelHijackWriter) Write(p []byte) (int, error) {
	if w.hijacked {
		w.t.Error("wrote a response body after hijack")
	}
	return w.ResponseWriter.Write(p)
}

func TestGatewayTCPTunnelSetupDeadline(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		remote      bool
		stallHijack bool
	}{{"established local", false, false}, {"established remote", true, false}, {"timeout at local hijack", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			backend, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := backend.Accept()
				if err == nil {
					defer conn.Close()
					_, _ = io.Copy(conn, conn)
				}
			}()
			cfg, engine := newJournalHTTPNode(t, "base", 5)
			cfg.HTTPPorts, cfg.PublicAppPorts = []int{8080, 8081}, []int{8080, 8081}
			cfg.PortMin = backend.Addr().(*net.TCPAddr).Port
			cfg.PortMax = cfg.PortMin + 2
			serve := httptest.NewServer
			handoffDone := make(chan struct{})
			if tc.stallHijack {
				serve = func(h http.Handler) *httptest.Server {
					return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if guestproxy.IsTCPTunnelUpgrade(r) && r.URL.Path == "/race" {
							defer close(handoffDone)
							w = &stallTunnelHijackWriter{ResponseWriter: w, t: t}
						}
						h.ServeHTTP(w, r)
					}))
				}
			}
			f := newJournalHTTPFixture(t, cfg, engine, tc.remote, serve)
			created := f.request(f.public, "POST", "/v2/sandboxes", `{"timeout":60,"tcpPorts":[8080]}`, nil, 201)
			id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
			if tc.stallHijack {
				h := datagateway.NewHandlerWithOptions(f.app.resolveDataTarget, datagateway.HandlerOptions{SandboxDomain: f.app.cfg.SandboxDomain, MaxConcurrentTCPTunnels: 1})
				f.app.dataHandler.Store(&h)
				conn, err := net.DialTimeout("tcp", f.server.Listener.Addr().String(), 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := fmt.Fprintf(conn, "GET /race HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: cellglen-tcp\r\nX-CellGlen-TCP-Version: 1\r\nE2b-Sandbox-Id: %s\r\nE2b-Sandbox-Port: 8080\r\nX-Access-Token: %s\r\n\r\n", id, token); err != nil {
					t.Fatal(err)
				}
				if _, err := bufio.NewReader(conn).ReadByte(); err != io.EOF {
					t.Fatalf("late local hijack must close without an HTTP response, read error=%v", err)
				}
				for _, ch := range []<-chan struct{}{handoffDone, done} {
					select {
					case <-ch:
					case <-time.After(3 * time.Second):
						t.Fatal("local handoff leaked the handler or guest connection")
					}
				}
				if _, _, err := dialTCPTunnel(f, false, id, 8080, "invalid", http.StatusUnauthorized); err != nil {
					t.Fatalf("timed-out local handoff leaked its permit: %v", err)
				}
				return
			}
			conn, reader, err := dialTCPTunnel(f, tc.remote, id, 8080, token, http.StatusSwitchingProtocols)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
				t.Fatal(err)
			}
			echo := func(payload string) {
				t.Helper()
				if _, err := io.WriteString(conn, payload); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(reader, got); err != nil || string(got) != payload {
					t.Fatalf("echo: got %q, %v, want %q", got, err, payload)
				}
			}
			echo("\x00\xffbefore setup deadline\r\n")
			time.Sleep(10*time.Second + 100*time.Millisecond)
			echo("\xfe\x00after setup deadline\r\n")
			if err := conn.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatalf("closing the stream: %v", err)
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("guest socket survived the connection")
			}
		})
	}
}

func isTCPTimeout(err error) bool {
	e, ok := err.(net.Error)
	return ok && e.Timeout()
}
