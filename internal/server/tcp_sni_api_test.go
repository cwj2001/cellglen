package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
)

type policyDirectPeerEngine struct{ *controllerStateEngine }

func (e policyDirectPeerEngine) DirectPeerAddr(string) (netip.Addr, error) {
	return netip.AddrFrom4([4]byte{127, 0, 0, 1}), nil
}

func dialSignedTCP(t *testing.T, addr, host string, roots *x509.CertPool) *tls.Conn {
	t.Helper()
	// The fixture CA signs loopback, not the ephemeral bearer hostname.
	// Still verify the peer against the pinned CA while sending signed SNI.
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{
		ServerName: host, InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: "127.0.0.1"})
			return err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(4 * time.Second))
	return c
}

func TestDirectPeerRefreshReplacesStaticPortsAndRetiresOldCapacity(t *testing.T) {
	for _, admission := range []bool{false, true} {
		for _, direct := range []bool{false, true} {
			t.Run(fmt.Sprintf("admission=%t/direct=%t", admission, direct), func(t *testing.T) {
				d, nodes := capacityTestRouter(t, 1)
				n := nodes[0]
				n.info.DynamicHTTPPorts = direct
				n.info.HTTPPorts = []int{8080}
				info := n.info
				info.HTTPPorts = []int{9000}
				info.Placement = capacityTestProjection(info, n.placement.sequence, 7000)
				var accepted bool
				if admission {
					accepted = d.refreshAdmission(n, info)
				} else {
					start, _ := d.beginObservation(n)
					accepted = d.recordObservation(n, info, d.cluster, start)
				}
				info.HTTPPorts[0] = 9100
				if accepted != direct || n.placement.info != nil || n.info.AllowsHTTPPort(9000) != direct || n.info.AllowsHTTPPort(8080) == direct {
					t.Fatalf("refresh accepted=%t ports=%v stale placement=%t", accepted, n.info.HTTPPorts, n.placement.info != nil)
				}
				capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {})
				if n.placement.info == nil {
					t.Fatal("fresh resource sequence did not restore placement")
				}
			})
		}
	}
}

func TestLegacyPortCapPlacement(t *testing.T) {
	d, nodes := capacityTestRouter(t, 2)
	ports := make([]int, nodeagent.PlacementMaxHTTPPorts+1)
	for i := range ports {
		ports[i] = 8000 + i
	}
	for i, n := range nodes {
		n.info.DynamicHTTPPorts = i == 1
		n.info.HTTPPorts = slices.Clone(ports)
	}
	s := &sandboxGateway{router: d}
	for _, async := range []bool{false, true} {
		for _, count := range []int{16, 17} {
			scores, err := s.placementLabels("test", nil, ports[:count], nil, async, nil)
			if err != nil || scores.allows(nodes[0]) != (count == 16) || !scores.allows(nodes[1]) {
				t.Fatalf("async=%v count=%d: incorrect placement %v %v", async, count, scores, err)
			}
		}
	}
}

func TestControllerNodeHTTPPortPolicy(t *testing.T) {
	f := newControllerHTTPFixtureWithEngine(t, nil, 1, 1, func(cfg *Config) {
		cfg.TCPTLSListen, cfg.TCPDomain = "127.0.0.1:0", "apps.example"
	}, func(_ int, cfg *nodeagent.Config) {
		cfg.HTTPPorts = []int{8080}
	}, func(e *controllerStateEngine, _ *worker.NodeResources) worker.Engine {
		return policyDirectPeerEngine{e}
	})
	const path = "/internal/nodes/node-a/policy"
	const create = "/v2/sandboxes"
	const anyApp = `{"httpPortPolicy":{"mode":"any_app"}}`
	const rangeOnly = `{"httpPortPolicy":{"mode":"allowlist","ranges":[{"min":3000,"max":3009}]}}`
	createSandbox := func(ports string, want int) string {
		t.Helper()
		v := f.request(f.public, "POST", create, `{"envVars":{"PRIVATE":"retained"},`+ports+`}`, nil, want)
		id, _ := v["sandboxID"].(string)
		return id
	}
	f.request(f.public, "POST", path, anyApp, nil, 403)
	f.request(f.admin, "POST", path, `{"httpPortPolicy":{"mode":"allowlist","ranges":[{"min":49982,"max":49984}]}}`, nil, 400)
	createSandbox(`"tcpPorts":[6379]`, 503)
	createSandbox(`"httpPorts":[3000]`, 503)
	f.request(f.admin, "POST", path, anyApp, nil, 204)
	createSandbox(`"tcpPorts":[49983]`, 400)
	createSandbox(`"httpPorts":[49983]`, 400)
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	if backend.Addr().(*net.TCPAddr).Port == core.EnvdPort {
		// Leave the reserved port bound until the test has its application port.
		backend, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer backend.Close()
	}
	port := backend.Addr().(*net.TCPAddr).Port
	go func() {
		conn, err := backend.Accept()
		if err == nil {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			io.Copy(conn, conn)
		}
	}()
	id := createSandbox(fmt.Sprintf(`"tcpPorts":[6379,%d],"httpPorts":[3000]`, port), 201)
	endpoint := create + "/" + id + "/tcp-endpoint"
	issued := f.request(f.public, "POST", endpoint, fmt.Sprintf(`{"port":%d}`, port), nil, 200)
	tcpAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(issued["port"].(float64))))
	c := dialSignedTCP(t, tcpAddr, issued["host"].(string), f.public.Transport.(*http.Transport).TLSClientConfig.RootCAs)
	defer c.Close()
	if _, err := io.WriteString(c, "PING"); err != nil {
		t.Fatal(err)
	}
	var reply [4]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil || string(reply[:]) != "PING" {
		t.Fatalf("dynamic direct-peer relay: %q, %v", reply, err)
	}

	f.state(0, "drain")
	before := f.request(f.admin, "GET", path, "", nil, 200)
	f.request(f.admin, "POST", path, rangeOnly, nil, 204)
	var netErr net.Error
	if _, err := c.Read(reply[:]); err == nil || errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatalf("policy revocation did not close the live relay: %v", err)
	}
	after := f.request(f.admin, "GET", path, "", nil, 200)
	if after["state"] != "draining" || after["maxInstances"] != before["maxInstances"] ||
		after["maxSnapshots"] != before["maxSnapshots"] || after["revision"] != before["revision"].(float64)+1 {
		t.Fatalf("port-only update changed unrelated policy: before=%v after=%v", before, after)
	}
	f.request(f.public, "POST", endpoint, `{"port":6379}`, nil, 403)
	f.request(f.public, "DELETE", create+"/"+id, "", nil, 204)
	f.state(0, "ready")
	createSandbox(`"tcpPorts":[6379]`, 503)
	createSandbox(`"httpPorts":[3010]`, 503)
	id = createSandbox(`"httpPorts":[3000],"tcpPorts":[3009]`, 201)
	f.request(f.public, "DELETE", create+"/"+id, "", nil, 204)
	f.request(f.admin, "POST", path, `{"httpPortPolicy":{}}`, nil, 204)
	createSandbox(`"httpPorts":[3000]`, 503)
	createSandbox(`"httpPorts":[8080]`, 201)

	if err := f.app.Close(); err != nil {
		t.Fatal(err)
	}
	if probe, err := net.DialTimeout("tcp", tcpAddr, time.Second); err == nil {
		probe.Close()
		t.Fatal("controller shutdown left its colocated TCP listener open")
	}
}

func TestTCPPublicEndpointConfig(t *testing.T) {
	base, _ := reloadConfig(t, nil)
	base.SandboxDomain = "Apps.Example"
	identity := &datagateway.PublicTLS{CertFile: "tcp.crt", KeyFile: "tcp.key"}
	for _, tc := range []struct {
		name, listen, domain string
		public               int
		tls                  *datagateway.PublicTLS
		wantDomain           string
		wantPort             uint16
		invalid              bool
	}{
		{name: "disabled"},
		{name: "standalone", domain: "TCP.Example", public: 6443, wantDomain: "tcp.example", wantPort: 6443},
		{name: "listener-fallback", listen: "127.0.0.1:8443", tls: identity, wantDomain: "apps.example", wantPort: 8443},
		{name: "public-override", listen: "127.0.0.1:8443", domain: "TCP.Example", public: 6443, tls: identity, wantDomain: "tcp.example", wantPort: 6443},
		{name: "ephemeral-bind-only", listen: "127.0.0.1:0", tls: identity, wantDomain: "apps.example"},
		{name: "public-port-without-domain", public: 6443, invalid: true},
		{name: "domain-without-public-port-or-listener", domain: "tcp.example", invalid: true},
		{name: "standalone-invalid-domain", domain: "https://tcp.example", public: 6443, invalid: true},
		{name: "standalone-oversized-domain", domain: strings.Repeat("a.", 95) + "example", public: 6443, invalid: true},
		{name: "negative-public-port", domain: "tcp.example", public: -1, invalid: true},
		{name: "oversized-public-port", domain: "tcp.example", public: 65536, invalid: true},
		{name: "tls-without-listener", domain: "tcp.example", public: 6443, tls: identity, invalid: true},
		{name: "public-port-does-not-hide-invalid-bind", listen: "127.0.0.1:65536", public: 6443, tls: identity, invalid: true},
		{name: "public-port-does-not-enable-plaintext", listen: "127.0.0.1:8443", public: 6443, invalid: true},
		{name: "incomplete-tls-identity", listen: "127.0.0.1:8443", public: 6443, tls: &datagateway.PublicTLS{CertFile: "tcp.crt"}, invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			cfg.TCPTLSListen, cfg.TCPDomain, cfg.TCPPublicPort, cfg.TCPTLS = tc.listen, tc.domain, tc.public, tc.tls
			got, err := NormalizeConfigFields(cfg)
			if tc.invalid {
				if err == nil {
					t.Fatal("invalid TCP endpoint configuration accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			domain, port, err := got.tcpAdvertisedEndpoint()
			if err != nil || got.TCPTLSListen != tc.listen || got.TCPDomain != tc.wantDomain ||
				domain != tc.wantDomain || port != tc.wantPort {
				t.Fatalf("TCP endpoint %q:%d with listener %q (err=%v), want %q:%d with listener %q",
					domain, port, got.TCPTLSListen, err, tc.wantDomain, tc.wantPort, tc.listen)
			}
		})
	}
}

func TestMintTCPEndpointStandaloneGateway(t *testing.T) {
	cfg, engine := newJournalHTTPNode(t, "base", 5)
	cfg.HTTPPorts, cfg.PortMin, cfg.PortMax = []int{6379}, 12000, 12001
	f := newJournalHTTPFixture(t, cfg, engine, true, func(handler http.Handler) *httptest.Server {
		app := handler.(*Server)
		app.cfg.TCPDomain, app.cfg.TCPPublicPort = "tcp-gateway.example", 6443
		if listener, _, err := app.openTCPTLSListener(); listener != nil || err != nil {
			if listener != nil {
				listener.Close()
			}
			t.Fatalf("standalone endpoint unexpectedly configured a local listener: %v", err)
		}
		return httptest.NewServer(handler)
	})
	created := f.request(f.public, "POST", "/v2/sandboxes", `{"tcpPorts":[6379]}`, nil, 201)
	id, key := created["sandboxID"].(string), created["envdAccessToken"].(string)
	issued := f.request(f.public, "POST", "/v2/sandboxes/"+id+"/tcp-endpoint", `{"port":6379}`, nil, 200)
	host, _ := issued["host"].(string)
	auth, err := guestproxy.ParseTCPSNIHost(host, "tcp-gateway.example", time.Now())
	if err != nil || guestproxy.VerifyTCPSNI(key, auth, time.Now()) != nil ||
		auth.SandboxID != id || auth.Port != 6379 || issued["port"] != float64(6443) ||
		issued["sandboxPort"] != float64(6379) || issued["tls"] != true {
		t.Fatal("native TLS capability does not describe the standalone gateway")
	}
}

func TestMintTCPEndpointAndRelay(t *testing.T) {
	for _, remote := range []bool{false, true} {
		t.Run(fmt.Sprintf("remote=%t", remote), func(t *testing.T) {
			backend, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			go func() {
				for {
					c, err := backend.Accept()
					if err != nil {
						return
					}
					go func() {
						defer c.Close()
						c.SetDeadline(time.Now().Add(5 * time.Second))
						b := make([]byte, 4)
						if _, err := io.ReadFull(c, b); err != nil {
							return
						}
						c.Write(b)
						data, err := io.ReadAll(c)
						if err == nil {
							c.Write(data)
						}
					}()
				}
			}()
			cfg, engine := newJournalHTTPNode(t, "base", 5)
			cfg.HTTPPorts = []int{6379, 6380}
			cfg.PortMin = backend.Addr().(*net.TCPAddr).Port
			cfg.PortMax = cfg.PortMin + 2
			ca := newControllerCA(t)
			files := ca.identity(t, "public-tcp")
			reload, reloadPath := reloadConfig(t, nil)
			reload.TCPDomain, reload.TCPTLSListen = "apps.example", "127.0.0.1:0"
			reload.TCPTLS = &datagateway.PublicTLS{CertFile: files.CertFile, KeyFile: files.KeyFile}
			reload.APIKeySHA256 = fmtHash("test-api-key")
			writeReloadConfig(t, reloadPath, reload)
			hot, err := NewServerHotReloader(reloadPath, &reload)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var listener net.Listener
			done := make(chan error, 1)
			f := newJournalHTTPFixture(t, cfg, engine, remote, func(handler http.Handler) *httptest.Server {
				app := handler.(*Server)
				app.cfg.TCPTLSListen, app.cfg.TCPTLS, app.cfg.hot = reload.TCPTLSListen, reload.TCPTLS, hot
				var tcpConfig tcpTLSConfig
				listener, tcpConfig, err = app.openTCPTLSListener()
				if err != nil {
					t.Fatal(err)
				}
				go func() { done <- app.serveTCPTLSListener(ctx, listener, tcpConfig) }()
				return httptest.NewServer(handler)
			})
			created := f.request(f.public, "POST", "/v2/sandboxes", `{"tcpPorts":[6379,9000]}`, nil, 201)
			id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
			type result struct {
				Host              string
				Port, SandboxPort int
				TLS               bool
				ExpiresAt         time.Time
			}
			mint := func(sid, key, body string, status int) result {
				t.Helper()
				r, err := http.NewRequest("POST", f.server.URL+"/v2/sandboxes/"+sid+"/tcp-endpoint", strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("X-API-KEY", key)
				res, err := f.public.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				b, err := io.ReadAll(res.Body)
				if err != nil || res.StatusCode != status || strings.Contains(string(b), token) || res.Header.Get("Cache-Control") != "no-store" {
					t.Fatalf("mint: %d want %d: %v", res.StatusCode, status, err)
				}
				var got result
				if err := json.Unmarshal(b, &got); err != nil {
					t.Fatal(err)
				}
				if status != 200 && got.Host != "" {
					t.Fatal("rejection leaked bearer host")
				}
				return got
			}
			const valid = `{"port":6379}`
			mint(id, "bad", valid, 401)
			mint("missing", f.key, valid, 404)
			for _, body := range []string{`{}`, `{"port":0}`, `{"port":49983}`, `{"port":65536}`, `{"port":6379,"ttlSeconds":9}`, `{"port":6379,"ttlSeconds":3601}`, `{"port":6379,"extra":1}`} {
				mint(id, f.key, body, 400)
			}
			mint(id, f.key, `{"port":6380}`, 403)
			mint(id, f.key, `{"port":9000}`, 403)
			for _, ttl := range []int{10, 3600} {
				e := mint(id, f.key, fmt.Sprintf(`{"port":6379,"ttlSeconds":%d}`, ttl), 200)
				if left := time.Until(e.ExpiresAt); left <= time.Duration(ttl-3)*time.Second || left > time.Duration(ttl)*time.Second {
					t.Fatal("wrong signed lifetime")
				}
			}
			e := mint(id, f.key, valid, 200)
			auth, err := guestproxy.ParseTCPSNIHost(e.Host, "apps.example", time.Now())
			if err != nil || guestproxy.VerifyTCPSNI(token, auth, time.Now()) != nil || auth.SandboxID != id || auth.Port != 6379 || !e.TLS || e.Port != listener.Addr().(*net.TCPAddr).Port || e.SandboxPort != 6379 || e.ExpiresAt.Unix() != auth.ExpUnix || time.Until(e.ExpiresAt) < 297*time.Second {
				t.Fatal("invalid native endpoint")
			}
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(ca.root)
			dial := func(host string) *tls.Conn {
				t.Helper()
				return dialSignedTCP(t, listener.Addr().String(), host, roots)
			}
			closed := func(c *tls.Conn) {
				t.Helper()
				defer c.Close()
				var b [1]byte
				_, err := c.Read(b[:])
				var netErr net.Error
				if err == nil || errors.As(err, &netErr) && netErr.Timeout() {
					t.Fatalf("expected prompt tunnel teardown: %v", err)
				}
			}
			forged, err := guestproxy.MintTCPSNIHost("invalid", id, 6379, "apps.example", e.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			closed(dial(forged))
			live := func() *tls.Conn {
				t.Helper()
				c := dial(e.Host)
				if _, err := io.WriteString(c, "PING"); err != nil {
					t.Fatal(err)
				}
				var b [4]byte
				if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "PING" {
					t.Fatalf("TLS-first relay failed: %v", err)
				}
				return c
			}
			c := live()
			defer c.Close()
			first := c.ConnectionState().PeerCertificates[0].SerialNumber
			ca.identity(t, "public-tcp")
			if err := hot.Reload(); err != nil {
				t.Fatal(err)
			}
			const payload = "\x00\xffbinary\r\n"
			if _, err := io.WriteString(c, payload); err != nil {
				t.Fatal(err)
			}
			if err := c.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if b, err := io.ReadAll(c); err != nil || string(b) != payload {
				t.Fatalf("reply after TLS FIN: %q %v", b, err)
			}
			c = live()
			if c.ConnectionState().PeerCertificates[0].SerialNumber.Cmp(first) == 0 {
				t.Fatal("new TLS connection retained the old listener certificate")
			}
			f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
			closed(c)
			mint(id, f.key, valid, 404)
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("listener did not stop")
			}
		})
	}
}
