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
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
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

func TestCreateTCPPortsWithNodeSelector(t *testing.T) {
	d, nodes := capacityTestRouter(t, 2)
	for _, n := range nodes {
		n.service = &e2bCompatMockService{owner: n.info.Owner, instances: make(map[string]core.Instance), snapshots: make(map[string]core.Snapshot)}
	}
	srv := controlPlaneHTTP(t, d, Config{
		NodeLabels: map[string]map[string]string{"node-01": {"zone": "east"}},
		PhaseTrace: true,
	})
	const selector = `"nodeSelector":{"matchLabels":{"zone":"east"}}`
	resp, body := doE2BReq(t, srv, "test-key", "POST", "/v2/sandboxes", `{`+selector+`,"tcpPorts":[9000,8080]}`)
	var created struct{ SandboxID string }
	if resp.StatusCode != 201 || json.Unmarshal(body, &created) != nil {
		t.Fatalf("create: %d %s", resp.StatusCode, body)
	}
	inst, err := nodes[1].service.Instance(t.Context(), created.SandboxID)
	if err != nil || inst.Metadata[guestproxy.TCPPortsMetadata] != created.SandboxID+`:[8080,9000]` {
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
				conn, err := net.DialTimeout("tcp", f.server.Listener.Addr().String(), 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close() })
				conn.SetDeadline(time.Now().Add(4 * time.Second))
				fmt.Fprint(conn, "GET /healthz HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: cellglen-tcp\r\nX-CellGlen-TCP-Version: 1\r\n")
				if tc.remote {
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
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != want {
					t.Fatalf("port %d: %s, want %d", port, resp.Status, want)
				}
				if want != 101 {
					resp.Body.Close()
					conn.Close()
				} else if resp.Header.Get(guestproxy.HeaderTCPTunnelVersion) != "1" {
					t.Fatal("missing TCP handshake version")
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

func isTCPTimeout(err error) bool {
	e, ok := err.(net.Error)
	return ok && e.Timeout()
}
