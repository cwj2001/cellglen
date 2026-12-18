package firecracker

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestSlotPeerAddr(t *testing.T) {
	for slot, want := range map[int]string{1: "10.200.0.3", 128: "10.200.1.1", 32767: "10.200.255.255"} {
		if got, err := SlotPeerAddr(slot); err != nil || got.String() != want {
			t.Errorf("slot %d: got %v, %v; want %s", slot, got, err, want)
		}
	}
	for _, slot := range []int{-1, 0, 32768} {
		if addr, err := SlotPeerAddr(slot); err == nil || addr.IsValid() {
			t.Errorf("invalid slot %d produced %v, %v", slot, addr, err)
		}
	}
}

type localPortConn struct {
	net.Conn
	port, linger int
	closed       bool
}

func (c *localPortConn) LocalAddr() net.Addr { return &net.TCPAddr{Port: c.port} }
func (c *localPortConn) SetLinger(seconds int) error {
	if !c.closed {
		c.linger = seconds
	}
	return nil
}
func (c *localPortConn) Close() error { c.closed = true; return nil }

func TestSlotPeerDialContextCollisions(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ports []int
		fail  bool
	}{
		{"clean fourth attempt", []int{15353, 18080, 15353, 42123}, false},
		{"exhausted", []int{18080, 15353, 18080, 15353}, true},
		{"dial error after collision", []int{18080, 0}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sockets []*localPortConn
			calls := 0
			dial := SlotPeerDialContext(func(ctx context.Context, network, address string) (net.Conn, error) {
				if ctx != t.Context() || network != "tcp4" || address != "10.200.0.3:49983" || calls >= len(tc.ports) {
					t.Fatalf("unexpected dial %d: %s %s", calls+1, network, address)
				}
				for _, c := range sockets {
					if c.closed || c.linger != -1 {
						t.Fatalf("colliding port %d released before retry finished", c.port)
					}
				}
				port := tc.ports[calls]
				calls++
				if port == 0 {
					return nil, context.Canceled
				}
				c := &localPortConn{port: port, linger: -1}
				sockets = append(sockets, c)
				return c, nil
			})
			conn, err := dial(t.Context(), "tcp4", "10.200.0.3:49983")
			if calls != len(tc.ports) || (err != nil) != tc.fail || (conn == nil) != tc.fail {
				t.Fatalf("dial: %d calls, conn %v, error %v", calls, conn, err)
			}
			if tc.ports[calls-1] == 0 && !errors.Is(err, context.Canceled) {
				t.Fatalf("lost dial error: %v", err)
			}
			for _, c := range sockets {
				if c.port == 42123 {
					if conn != c || c.closed || c.linger != -1 {
						t.Fatal("clean connection was not returned intact")
					}
				} else if !c.closed || c.linger != 0 {
					t.Errorf("rejected port %d not reset before close: %+v", c.port, c)
				}
			}
		})
	}
}

func TestDialSlotPeerContextRejectsInvalidEndpoints(t *testing.T) {
	for _, endpoint := range []netip.AddrPort{
		{}, netip.MustParseAddrPort("127.0.0.1:0"), netip.MustParseAddrPort("[::1]:80"),
		netip.MustParseAddrPort("[::ffff:127.0.0.1]:80"), netip.MustParseAddrPort("[fe80::1%eth0]:80"),
	} {
		conn, err := DialSlotPeerContext(t.Context(), endpoint.Addr(), endpoint.Port())
		var opErr *net.OpError
		if conn != nil || err == nil || errors.As(err, &opErr) {
			t.Errorf("did not reject %v before dialing: %v", endpoint, err)
		}
	}
}

func TestSlotPeerLoopbackTCPAndHTTP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()
	endpoint := server.Listener.Addr().(*net.TCPAddr).AddrPort()
	conn, err := DialSlotPeerContext(t.Context(), endpoint.Addr().Unmap(), endpoint.Port())
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	tr := NewSlotPeerHTTPTransport()
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 2 * time.Second}
	res, err := client.Get(server.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("peer health: %s", res.Status)
	}
}
