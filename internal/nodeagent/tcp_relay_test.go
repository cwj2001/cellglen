package nodeagent

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/guestproxy"
)

type tcpRelayWriter struct {
	*httptest.ResponseRecorder
	conn net.Conn
}

func (*tcpRelayWriter) EnableFullDuplex() error { return nil }

func (w *tcpRelayWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

func TestTCPRelayDoesNotWriteHTTPAfterHijack(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	mustOK(t, err)
	defer listener.Close()
	a, i, _ := NewTCPStreamTest(t, listener.Addr().(*net.TCPAddr).Port)
	r := httptest.NewRequest(http.MethodGet, "/v1/executions/"+i.ID+"/", nil)
	r.Header.Set("E2b-Sandbox-Id", i.ID)
	r.Header.Set("E2b-Sandbox-Port", "8080")
	r.Header.Set("X-Access-Token", i.AccessToken)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", guestproxy.TCPTunnelUpgradeProtocol)
	r.Header.Set(guestproxy.HeaderTCPTunnelVersion, guestproxy.TCPTunnelProtocolVersion)
	client, downstream := net.Pipe()
	defer downstream.Close()
	defer client.Close()
	deadline := time.Now().Add(3 * time.Second)
	mustOK(t, client.SetDeadline(deadline))
	mustOK(t, listener.SetDeadline(deadline))
	w := &tcpRelayWriter{ResponseRecorder: httptest.NewRecorder(), conn: downstream}
	done := make(chan any, 1)
	go func() {
		defer func() { done <- recover() }()
		a.relay(w, r, i.Owner.Generation)
	}()

	br := bufio.NewReader(client)
	res, err := http.ReadResponse(br, nil)
	mustOK(t, err)
	if res.StatusCode != http.StatusSwitchingProtocols || res.Header.Get("Upgrade") != guestproxy.TCPTunnelUpgradeProtocol {
		t.Fatalf("unexpected relay handshake: %s %v", res.Status, res.Header)
	}
	guest, err := listener.Accept()
	mustOK(t, err)
	defer guest.Close()
	mustOK(t, guest.SetDeadline(deadline))
	const payload = "\x00raw guest data\xff"
	_, err = io.WriteString(guest, payload)
	mustOK(t, err)
	got := make([]byte, len(payload))
	_, err = io.ReadFull(br, got)
	mustOK(t, err)
	if string(got) != payload {
		t.Fatalf("relayed data = %q, want %q", got, payload)
	}
	mustOK(t, guest.Close())
	mustOK(t, client.Close())
	select {
	case p := <-done:
		if p != nil {
			t.Fatalf("relay panicked after hijack: %v", p)
		}
	case <-time.After(time.Until(deadline)):
		t.Fatal("relay did not finish after the client closed")
	}
	if w.Code != http.StatusOK || len(w.Header()) != 0 || w.Body.Len() != 0 || w.Flushed {
		t.Fatalf("relay attempted a second HTTP response: %d %v %q", w.Code, w.Header(), w.Body)
	}
}
