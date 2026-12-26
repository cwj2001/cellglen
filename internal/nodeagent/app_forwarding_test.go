package nodeagent_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestRewriteAppForwardingDistinguishesEmptyPinFromNoPin(t *testing.T) {
	in := httptest.NewRequest(http.MethodGet, "https://relay.example/app", nil)
	in.RemoteAddr = "192.0.2.25:1234"
	in.Header.Set("X-Forwarded-For", "203.0.113.42")
	in.Header.Set("X-Forwarded-Proto", "http")

	for _, tc := range []struct {
		name, host, peer, scheme string
		pinned                   bool
	}{
		{name: "empty pin", host: "", peer: "203.0.113.42", scheme: "http", pinned: true},
		{name: "no pin", host: "relay.example", peer: "192.0.2.25", scheme: "https"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := in.Clone(t.Context())
			if tc.pinned {
				guestproxy.RewriteAppForwardingPinned(out, in, "", true)
			} else {
				guestproxy.RewriteAppForwarding(out, in, "")
			}
			if out.Host != tc.host {
				t.Errorf("rewrite Host = %q, want %q", out.Host, tc.host)
			}
			checkForwardingHeaders(t, out.Header, tc.host, tc.peer, tc.scheme)
		})
	}
}

func TestGatewayRelaysEmptyPublicHost(t *testing.T) {
	const publicPeer = "203.0.113.42"
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkForwardingHeaders(t, r.Header, "", publicPeer, "http")
		for _, name := range []string{nodeagent.HeaderPublicHost, nodeagent.HeaderPublicApp, "Forwarded", "X-Forwarded-Port"} {
			if values := r.Header.Values(name); len(values) != 0 {
				t.Errorf("unexpected app header %s: %q", name, values)
			}
		}
		io.WriteString(w, r.Host)
	})
	fixture := nodeagent.NewAppStreamFixtureTest(t, app, "gateway", 60)
	gateway, err := datagateway.New(datagateway.Config{
		Listen: "127.0.0.1:0", ClusterID: fixture.ClusterID, GatewayIdentity: "stream-gateway", TLS: fixture.GatewayTLS,
		PublicTLS:      datagateway.PublicTLS{CertFile: fixture.GatewayTLS.CertFile, KeyFile: fixture.GatewayTLS.KeyFile},
		PublicAppPorts: []int{8080},
		Nodes:          []datagateway.Node{{ID: fixture.NodeID, Incarnation: fixture.Incarnation, Identity: fixture.NodeID, URL: fixture.NodeURL}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "" {
			t.Errorf("public ingress Host = %q, want empty", r.Host)
		}
		// Give the public ingress a deterministic address distinct from the
		// gateway's actual loopback peer on the mTLS hop.
		r.RemoteAddr = net.JoinHostPort(publicPeer, "1234")
		gateway.ServeHTTP(w, r)
	}))
	defer server.Close()

	// An HTTP/1.0 origin-form request can omit Host on the wire.
	conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err = fmt.Fprintf(conn, "GET /app HTTP/1.0\r\nE2b-Sandbox-Id: %s\r\nE2b-Sandbox-Port: 8080\r\n"+
		"%s: spoof.example\r\n%s: second.example\r\n"+
		"X-Forwarded-Host: spoof.example\r\nX-Forwarded-For: 198.51.100.9\r\nX-Forwarded-Proto: https\r\n"+
		"X-Forwarded-Port: 443\r\nForwarded: for=198.51.100.9;proto=https\r\n\r\n",
		fixture.Instance.ID, nodeagent.HeaderPublicHost, nodeagent.HeaderPublicHost)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("app response %s: %q", resp.Status, body)
	}
	// net/http falls back to the guest URL when writing an empty Host.
	guestPort, ok := fixture.Instance.HostPort(8080)
	if !ok {
		t.Fatal("missing guest port mapping")
	}
	if want := net.JoinHostPort("127.0.0.1", strconv.Itoa(guestPort)); string(body) != want {
		t.Errorf("app Host = %q, want guest transport authority %q", body, want)
	}
}

func checkForwardingHeaders(t *testing.T, headers http.Header, host, peer, scheme string) {
	t.Helper()
	for _, field := range []struct{ name, want string }{
		{"X-Forwarded-Host", host},
		{"X-Forwarded-For", peer},
		{"X-Forwarded-Proto", scheme},
	} {
		if got := headers.Values(field.name); !slices.Equal(got, []string{field.want}) {
			t.Errorf("%s = %q, want one value %q", field.name, got, field.want)
		}
	}
}
