package guestproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func tcpTestRequest() *http.Request {
	r := request(http.MethodGet, "/")
	r.Header.Set("E2b-Sandbox-Port", "8080")
	r.Header.Set("Connection", "keep-alive, UpGrAdE")
	r.Header.Set("Upgrade", "CellGlen-TCP")
	r.Header.Set("X-CellGlen-TCP-Version", "1")
	return r
}

func tcpTestPolicy(port uint16) TCPTunnelPolicy {
	return TCPTunnelPolicy{SandboxID: "sbx-owned", AccessToken: "current-token", TCPPorts: []uint16{port}}
}

func TestTCPTunnelPolicy(t *testing.T) {
	policy := tcpTestPolicy(8080)
	policy.TCPPorts = append(policy.TCPPorts, 0, core.EnvdPort)
	if IsTCPTunnelUpgrade(nil) || !IsTCPTunnelUpgrade(tcpTestRequest()) || IsTCPTunnelUpgrade(handshakeRequest()) {
		t.Fatal("TCP upgrade dispatch confused with a missing request or WebSocket")
	}
	if _, problem := ValidateTCPTunnelRequest(nil, policy); problem == nil {
		t.Fatal("accepted nil request")
	}
	for _, tc := range []struct {
		name   string
		status int
		change func(*http.Request)
	}{
		{"envd", 403, func(r *http.Request) { r.Header.Set("E2b-Sandbox-Port", "49983") }},
		{"zero", 403, func(r *http.Request) { r.Header.Set("E2b-Sandbox-Port", "0") }},
		{"out of range", 403, func(r *http.Request) { r.Header.Set("E2b-Sandbox-Port", "65536") }},
		{"leading zero", 403, func(r *http.Request) { r.Header.Set("E2b-Sandbox-Port", "08080") }},
		{"undeclared", 403, func(r *http.Request) { r.Header.Set("E2b-Sandbox-Port", "8081") }},
		{"missing port", 403, func(r *http.Request) { r.Header.Del("E2b-Sandbox-Port") }},
		{"duplicate port", 403, func(r *http.Request) { r.Header.Add("E2b-Sandbox-Port", "8080") }},
		{"case variant port", 403, func(r *http.Request) { r.Header["e2b-sandbox-port"] = []string{"8080"} }},
		{"missing ID", 401, func(r *http.Request) { r.Header.Del("E2b-Sandbox-Id") }},
		{"wrong ID", 401, func(r *http.Request) { r.Header.Set("E2b-Sandbox-Id", "other") }},
		{"duplicate ID", 401, func(r *http.Request) { r.Header.Add("E2b-Sandbox-Id", "sbx-owned") }},
		{"case variant ID", 401, func(r *http.Request) { r.Header["E2B-Sandbox-ID"] = []string{"sbx-owned"} }},
		{"missing token", 401, func(r *http.Request) { r.Header.Del("X-Access-Token") }},
		{"empty token", 401, func(r *http.Request) { r.Header.Set("X-Access-Token", "") }},
		{"wrong token", 401, func(r *http.Request) { r.Header.Set("X-Access-Token", "expired-token") }},
		{"duplicate token", 401, func(r *http.Request) { r.Header.Add("X-Access-Token", "current-token") }},
		{"case variant token", 401, func(r *http.Request) { r.Header["x-access-token"] = []string{"current-token"} }},
		{"auth before port", 401, func(r *http.Request) {
			r.Header.Set("E2b-Sandbox-Port", "49983")
			r.Header.Set("X-Access-Token", "wrong")
		}},
		{"CONNECT", 403, func(r *http.Request) { r.Method = http.MethodConnect }},
		{"PUT", 403, func(r *http.Request) { r.Method = http.MethodPut }},
		{"DELETE", 403, func(r *http.Request) { r.Method = http.MethodDelete }},
		{"HTTP2", 426, func(r *http.Request) { r.ProtoMajor, r.ProtoMinor = 2, 0 }},
		{"HTTP1.0", 426, func(r *http.Request) { r.ProtoMinor = 0 }},
		{"no connection", 403, func(r *http.Request) { r.Header.Del("Connection") }},
		{"wrong connection", 403, func(r *http.Request) { r.Header.Set("Connection", "upgrade-insecure-requests") }},
		{"no upgrade", 403, func(r *http.Request) { r.Header.Del("Upgrade") }},
		{"empty upgrade", 403, func(r *http.Request) { r.Header.Set("Upgrade", "") }},
		{"websocket", 403, func(r *http.Request) { r.Header.Set("Upgrade", "websocket") }},
		{"h2c", 403, func(r *http.Request) { r.Header.Set("Upgrade", "h2c") }},
		{"duplicate upgrade", 403, func(r *http.Request) { r.Header.Add("Upgrade", "cellglen-tcp") }},
		{"case variant upgrade", 403, func(r *http.Request) { r.Header["upgrade"] = []string{"cellglen-tcp"} }},
		{"no version", 403, func(r *http.Request) { r.Header.Del(HeaderTCPTunnelVersion) }},
		{"wrong version", 403, func(r *http.Request) { r.Header.Set(HeaderTCPTunnelVersion, "01") }},
		{"duplicate version", 403, func(r *http.Request) { r.Header.Add(HeaderTCPTunnelVersion, "1") }},
		{"case variant version", 403, func(r *http.Request) { r.Header["x-cellglen-tcp-version"] = []string{"1"} }},
		{"body", 403, func(r *http.Request) { r.ContentLength = 1 }},
		{"chunked", 403, func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }},
		{"unknown length", 403, func(r *http.Request) {
			r.ContentLength, r.Body = -1, io.NopCloser(strings.NewReader("data"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tcpTestRequest()
			tc.change(r)
			got, problem := ValidateTCPTunnelRequest(r, policy)
			if got != (TCPTunnelRequest{}) || problem == nil || problem.Status != tc.status {
				t.Fatalf("want %d without a selection, got %+v, %v", tc.status, got, problem)
			}
		})
	}
}

func TestTCPTunnelHostAndInstance(t *testing.T) {
	var i core.Instance
	i.ID, i.AccessToken = "sbx-owned", "current-token"
	i.Ports = []core.PortMapping{{GuestPort: 8080}, {GuestPort: 8081}, {GuestPort: core.EnvdPort}}
	policy := TCPTunnelPolicy{Instance: &i, SandboxDomain: "apps.example", TCPPorts: []uint16{8080}}
	r := tcpTestRequest()
	r.Method = http.MethodPost
	r.Host = "8080-sbx-owned.ApPs.Example:443"
	r.Header.Del("E2b-Sandbox-Id")
	r.Header.Del("E2b-Sandbox-Port")
	want := TCPTunnelRequest{ID: i.ID, Token: i.AccessToken, TCPPort: 8080, Method: http.MethodPost}
	if got, problem := ValidateTCPTunnelRequest(r, policy); problem != nil || got != want {
		t.Fatalf("host selection: %+v, %v", got, problem)
	}
	for _, tc := range []struct {
		key, value string
		status     int
	}{
		{"E2b-Sandbox-Id", "other", 401}, {"E2b-Sandbox-Port", "8081", 403},
		{"e2b-sandbox-id", "sbx-owned", 401}, {"e2b-sandbox-port", "8080", 403},
		{"X-Access-Token", "stale", 401},
	} {
		bad := r.Clone(t.Context())
		bad.Header[tc.key] = []string{tc.value}
		if _, problem := ValidateTCPTunnelRequest(bad, policy); problem == nil || problem.Status != tc.status {
			t.Errorf("%s: want %d, got %v", tc.key, tc.status, problem)
		}
	}
	r.Host = "8080-foreign.apps.example"
	if _, problem := ValidateTCPTunnelRequest(r, policy); problem == nil || problem.Status != 401 {
		t.Fatalf("accepted foreign instance: %v", problem)
	}
	r.Host = "8081-sbx-owned.apps.example"
	if _, problem := ValidateTCPTunnelRequest(r, policy); problem == nil || problem.Status != 403 {
		t.Fatalf("HTTP declaration granted TCP access: %v", problem)
	}
	policy.Instance = nil
	r.Host = "8080-sbx-owned.apps.example"
	r.Header.Set("X-CellGlen-Public-App", "1")
	for _, tokens := range [][]string{nil, {""}, {"current-token", "current-token"}} {
		r.Header.Del("X-Access-Token")
		for _, token := range tokens {
			r.Header.Add("X-Access-Token", token)
		}
		if _, problem := ValidateTCPTunnelRequest(r, policy); problem == nil || problem.Status != 401 {
			t.Fatalf("public application granted access with tokens %v: %v", tokens, problem)
		}
	}
}

func TestTCPTunnelPortsAndPrivateHeaders(t *testing.T) {
	for _, bad := range [][]uint16{{0}, {core.EnvdPort}, {8080, 1, 8080}} {
		if _, err := NormalizeTCPPorts(bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	input := []uint16{65535, 1, 8080}
	ports, err := NormalizeTCPPorts(input)
	if err != nil || input[0] != 65535 {
		t.Fatalf("normalizing %v: %v", input, err)
	}
	input[0] = 0
	if !slices.Equal(ports, []uint16{1, 8080, 65535}) {
		t.Fatalf("port list was not independently sorted: %v", ports)
	}
	h := http.Header{"User-Agent": {"client"}}
	for _, key := range []string{"X-Access-Token", "X-API-KEY", "Authorization", "Proxy-Authorization", "X-CellGlen-Future", "E2b-Sandbox-Other"} {
		h.Set(key, "private")
		h[strings.ToLower(key)] = []string{"private"}
	}
	StripTCPTunnelHeaders(h)
	if len(h) != 1 || h.Get("User-Agent") != "client" {
		t.Fatalf("unexpected headers: %v", h)
	}
}

func TestTCPTunnelBeforeHijack(t *testing.T) {
	for _, tc := range []struct {
		name           string
		status         int
		reason         TCPTunnelCloseReason
		permits, dials int
	}{
		{"missing token", 401, TCPTunnelCloseRejected, 0, 0},
		{"unbound token", 401, TCPTunnelCloseRejected, 0, 0},
		{"invalid peer", 502, TCPTunnelCloseDialError, 0, 0},
		{"revoked", 503, TCPTunnelCloseRevoked, 0, 0},
		{"request canceled", 503, TCPTunnelCloseRevoked, 0, 0},
		{"revoked on acquire", 503, TCPTunnelCloseRevoked, 1, 0},
		{"revoked during dial", 503, TCPTunnelCloseRevoked, 1, 1},
		{"request canceled during dial", 503, TCPTunnelCloseRevoked, 1, 1},
		{"dial timeout", 502, TCPTunnelCloseDialError, 1, 1},
		{"dial failed", 502, TCPTunnelCloseDialError, 1, 1},
		{"revoked before hijack", 503, TCPTunnelCloseRevoked, 1, 1},
		{"hijack failed", 502, TCPTunnelCloseClientError, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, revoke := context.WithCancel(t.Context())
			defer revoke()
			caller, cancel := context.WithCancel(t.Context())
			defer cancel()
			r := tcpTestRequest().WithContext(caller)
			r.Header.Set("Authorization", "private")
			w := httptest.NewRecorder()
			var acquired, released, dials, closed int
			var observed TCPTunnelStats
			var peer net.Conn
			opts := TCPTunnelOptions{
				Policy: tcpTestPolicy(8080), PeerIP: "::1", Limiter: NewTCPTunnelLimiter(0),
				AcquirePermit: func() (func(), bool) {
					acquired++
					if tc.name == "revoked on acquire" {
						revoke()
					}
					return func() { released++ }, true
				},
				OnClose: func(stats TCPTunnelStats) {
					closed++
					observed = stats
					if acquired != released {
						t.Error("OnClose ran with a permit held")
					}
				},
				DialContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
					dials++
					if network != "tcp" || address != "[::1]:8080" || HasSelection(r) || r.Header.Get("Authorization") != "" || r.Header.Get(HeaderTCPTunnelVersion) != "" {
						t.Errorf("unexpected dial %s %s, headers %v", network, address, r.Header)
					}
					switch tc.name {
					case "revoked during dial":
						revoke()
					case "request canceled during dial":
						cancel()
					case "dial failed":
						return nil, errors.New("private dial details")
					case "revoked before hijack", "hijack failed":
						var conn net.Conn
						conn, peer = net.Pipe()
						t.Cleanup(func() { peer.Close() })
						if tc.name == "revoked before hijack" {
							revoke()
						}
						return conn, nil
					}
					select {
					case <-dialCtx.Done():
						return nil, dialCtx.Err()
					case <-time.After(time.Second):
						t.Fatal("dial not canceled")
						return nil, context.DeadlineExceeded
					}
				},
			}
			switch tc.name {
			case "missing token":
				r.Header.Del("X-Access-Token")
			case "unbound token":
				opts.Policy.AccessToken = ""
			case "invalid peer":
				opts.PeerIP = "guest.invalid:80"
			case "revoked":
				revoke()
			case "request canceled":
				cancel()
			case "dial timeout":
				opts.DialTimeout = 30 * time.Millisecond
			}
			var writer http.ResponseWriter = w
			if tc.name == "hijack failed" {
				bound, finish := BindStreamIO(w, r)
				defer finish()
				writer = BindUpgradeWriter(bound.Context(), w)
			}
			stats, err := ServeTCPTunnel(ctx, writer, r, opts)
			if err == nil || stats.CloseReason != tc.reason || stats != observed || closed != 1 || acquired != tc.permits || released != acquired || dials != tc.dials {
				t.Fatalf("stats=%+v error=%v observed=%+v closes=%d permits=%d/%d dials=%d", stats, err, observed, closed, acquired, released, dials)
			}
			var body struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			}
			if w.Code != tc.status || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" ||
				json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Code != tc.status || body.Message == "" || strings.Contains(body.Message, "private") {
				t.Fatalf("unexpected refusal: %d %v %s", w.Code, w.Header(), w.Body.String())
			}
			if peer != nil {
				tcpTestEOF(t, peer)
			}
		})
	}
}

func TestTCPTunnelSetupExpiryAroundHijack(t *testing.T) {
	for _, point := range []string{"during dial", "before hijack", "during hijack"} {
		t.Run(point, func(t *testing.T) {
			client, downstream := net.Pipe()
			upstream, guest := net.Pipe()
			defer client.Close()
			defer downstream.Close()
			defer upstream.Close()
			defer guest.Close()
			expired, expire := context.WithCancel(t.Context())
			defer expire()
			var attemptedHijack bool
			w := &hijackWriter{ResponseRecorder: httptest.NewRecorder(), conn: downstream, onHijack: func() {
				attemptedHijack = true
				expire()
			}}
			limiter := NewTCPTunnelLimiter(1)
			opts := TCPTunnelOptions{
				Policy: tcpTestPolicy(8080), PeerIP: "127.0.0.1", Limiter: limiter,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					switch point {
					case "during dial":
						expire()
						select {
						case <-ctx.Done():
						case <-time.After(time.Second):
							t.Error("setup expiry did not cancel the dial")
						}
						return nil, ctx.Err()
					case "before hijack":
						expire()
					}
					return upstream, nil
				},
			}
			ctx := WithTCPTunnelSetup(t.Context(), expired, func() bool { return expired.Err() != nil }, func() bool { return expired.Err() == nil })
			_, err := ServeTCPTunnel(ctx, w, tcpTestRequest(), opts)
			if !errors.Is(err, ErrUpgradeSetupTimeout) || ctx.Err() != nil || limiter.Active() != 0 {
				t.Fatalf("tunnel result %v, stream context %v, permits %d", err, ctx.Err(), limiter.Active())
			}
			if point == "during hijack" {
				if !attemptedHijack || w.Body.Len() != 0 || len(w.Header()) != 0 {
					t.Fatalf("timeout wrote HTTP after hijack: %v %q", w.Header(), w.Body)
				}
				tcpTestEOF(t, client)
			} else if attemptedHijack || w.Code != http.StatusGatewayTimeout || !strings.Contains(w.Body.String(), `"code":504`) {
				t.Fatalf("pre-hijack timeout: hijack=%t status=%d body=%q", attemptedHijack, w.Code, w.Body)
			}
			if point != "during dial" {
				tcpTestEOF(t, guest)
			}
		})
	}
}

const tcpTestHandshake = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: cellglen-tcp\r\nX-CellGlen-TCP-Version: 1\r\n\r\n"

func tcpTestReadHandshake(t *testing.T, r io.Reader) {
	t.Helper()
	got := make([]byte, len(tcpTestHandshake))
	if _, err := io.ReadFull(r, got); err != nil || string(got) != tcpTestHandshake {
		t.Fatalf("upgrade response %q, %v", got, err)
	}
}

func tcpTestEOF(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := conn.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("expected EOF, got %d bytes, %v", n, err)
	}
}

func tcpTestWait[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for tunnel I/O")
		var zero T
		return zero
	}
}

type tcpTestFailedFIN struct{ net.Conn }

func (tcpTestFailedFIN) CloseWrite() error { return io.ErrClosedPipe }

func TestTCPTunnelHijackAndCopyFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reason TCPTunnelCloseReason
	}{
		{"revoked at hijack", TCPTunnelCloseRevoked},
		{"revoked during bound hijack", TCPTunnelCloseRevoked},
		{"revoked while flushing", TCPTunnelCloseRevoked},
		{"handshake write timeout", TCPTunnelCloseClientError},
		{"no half-close", TCPTunnelCloseNormal},
		{"failed half-close", TCPTunnelCloseGuestError},
		{"guest read error", TCPTunnelCloseGuestError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, downstream := net.Pipe()
			upstream, guest := net.Pipe()
			defer client.Close()
			defer guest.Close()
			ctx, revoke := context.WithCancel(t.Context())
			defer revoke()
			w := &hijackWriter{ResponseRecorder: httptest.NewRecorder(), conn: downstream}
			var writer http.ResponseWriter = w
			r := tcpTestRequest()
			switch tc.name {
			case "revoked at hijack":
				w.onHijack = revoke
			case "revoked during bound hijack":
				bound, finish := BindStreamIO(w, r)
				defer func() {
					defer func() {
						if got := recover(); got != http.ErrAbortHandler {
							t.Errorf("finish after revocation panicked with %v, want ErrAbortHandler", got)
						}
					}()
					finish()
				}()
				writer = BindUpgradeWriter(bound.Context(), w)
				// The native hijacker succeeds, but revocation beats registration.
				w.onHijack = func() { RevokeStreamIO(bound.Context()) }
			}
			if tc.name == "failed half-close" {
				upstream = tcpTestFailedFIN{upstream}
			}
			opts := TCPTunnelOptions{
				Policy: tcpTestPolicy(8080), PeerIP: "127.0.0.1", Limiter: NewTCPTunnelLimiter(1),
				DialContext: func(context.Context, string, string) (net.Conn, error) { return upstream, nil },
			}
			if tc.name == "handshake write timeout" {
				opts.HandshakeWriteTimeout = 50 * time.Millisecond
			}
			done := make(chan tcpTestOutcome, 1)
			go func() {
				stats, err := ServeTCPTunnel(ctx, writer, r, opts)
				done <- tcpTestOutcome{stats: stats, err: err}
			}()
			_ = client.SetDeadline(time.Now().Add(time.Second))
			switch tc.name {
			case "revoked while flushing":
				// net.Pipe cannot finish the 101 write until we read the rest.
				if _, err := io.ReadFull(client, make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
				revoke()
			case "no half-close", "failed half-close", "guest read error":
				tcpTestReadHandshake(t, client)
				// Reading 101 alone doesn't prove the server has cleared its
				// write deadline. Closing a net.Pipe then can fail that operation
				// instead of delivering EOF to an established copy loop.
				_ = guest.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := client.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
				var b [1]byte
				if _, err := io.ReadFull(guest, b[:]); err != nil || b[0] != 'x' {
					t.Fatalf("guest did not receive test byte: %q, %v", b, err)
				}
				if tc.name == "guest read error" {
					_ = upstream.SetReadDeadline(time.Now())
				} else {
					client.Close()
				}
			}
			out := tcpTestWait(t, done)
			if (tc.name == "revoked at hijack" || tc.name == "revoked during bound hijack") && !errors.Is(out.err, ErrLocalTCPTunnelHandled) {
				t.Errorf("hijacked tunnel returned %v, want ErrLocalTCPTunnelHandled", out.err)
			}
			stats := out.stats
			if stats.CloseReason != tc.reason || opts.Limiter.Active() != 0 || w.Body.Len() != 0 || len(w.Header()) != 0 {
				t.Fatalf("stats=%+v active=%d HTTP after hijack: %v %s", stats, opts.Limiter.Active(), w.Header(), w.Body.String())
			}
			tcpTestEOF(t, guest)
			if tc.name != "no half-close" && tc.name != "failed half-close" {
				tcpTestEOF(t, client)
			}
		})
	}
}

type tcpTestOutcome struct {
	stats, observed TCPTunnelStats
	err             error
	closes          int
	activeAtClose   int64
}

type tcpTestServer struct {
	server  *httptest.Server
	guest   *net.TCPListener
	limiter *TCPTunnelLimiter
	revoke  context.CancelFunc
	done    chan tcpTestOutcome
}

func newTCPTestServer(t *testing.T, opts TCPTunnelOptions) *tcpTestServer {
	t.Helper()
	var guest *net.TCPListener
	for {
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		// The OS ephemeral range can include the permanently reserved port.
		if ln.Addr().(*net.TCPAddr).Port != core.EnvdPort {
			guest = ln
			break
		}
	}
	opts.Policy = tcpTestPolicy(uint16(guest.Addr().(*net.TCPAddr).Port))
	opts.PeerIP = "127.0.0.1"
	if opts.Limiter == nil {
		opts.Limiter = NewTCPTunnelLimiter(1)
	}
	ctx, revoke := context.WithCancel(t.Context())
	s := &tcpTestServer{guest: guest, limiter: opts.Limiter, revoke: revoke, done: make(chan tcpTestOutcome, 4)}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		local := opts
		var out tcpTestOutcome
		local.OnClose = func(stats TCPTunnelStats) {
			out.observed, out.activeAtClose = stats, s.limiter.Active()
			out.closes++
		}
		out.stats, out.err = ServeTCPTunnel(ctx, w, r, local)
		s.done <- out
	}))
	t.Cleanup(s.server.Close)
	t.Cleanup(revoke)
	return s
}

func (s *tcpTestServer) result(t *testing.T, reason TCPTunnelCloseReason) TCPTunnelStats {
	t.Helper()
	out := tcpTestWait(t, s.done)
	if out.stats.CloseReason != reason || out.stats.Duration <= 0 || out.stats != out.observed || out.closes != 1 ||
		reason == TCPTunnelCloseNormal && out.err != nil || s.limiter.Limit() == 1 && (out.activeAtClose != 0 || s.limiter.Active() != 0) {
		t.Fatalf("want %s with settled tunnel, got %+v, active=%d", reason, out, s.limiter.Active())
	}
	return out.stats
}

func (s *tcpTestServer) dial(t *testing.T, server *httptest.Server, method string, pipeline []byte) (*net.TCPConn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	header := fmt.Sprintf("%s / HTTP/1.1\r\nHost: sandbox.example\r\nConnection: keep-alive, Upgrade\r\nUpgrade: cellglen-tcp\r\nX-CellGlen-TCP-Version: 1\r\nE2b-Sandbox-Id: sbx-owned\r\nE2b-Sandbox-Port: %d\r\nX-Access-Token: current-token\r\nContent-Length: 0\r\n\r\n", method, s.guest.Addr().(*net.TCPAddr).Port)
	if _, err := conn.Write(append([]byte(header), pipeline...)); err != nil {
		t.Fatal(err)
	}
	return conn.(*net.TCPConn), bufio.NewReader(conn)
}

type tcpTestPair struct {
	client, guest *net.TCPConn
	reader        *bufio.Reader
}

func (s *tcpTestServer) open(t *testing.T, method string, pipeline []byte) tcpTestPair {
	t.Helper()
	client, reader := s.dial(t, s.server, method, pipeline)
	tcpTestReadHandshake(t, reader)
	return tcpTestPair{client, s.accept(t), reader}
}

func (s *tcpTestServer) accept(t *testing.T) *net.TCPConn {
	t.Helper()
	_ = s.guest.SetDeadline(time.Now().Add(time.Second))
	guest, err := s.guest.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { guest.Close() })
	_ = guest.SetDeadline(time.Now().Add(5 * time.Second))
	return guest
}

func TestTCPTunnelBinaryEchoAndHalfClose(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			s := newTCPTestServer(t, TCPTunnelOptions{})
			payload := make([]byte, 160<<10+91)
			for i := range payload {
				payload[i] = byte(i)
			}
			const prefix = 769
			p := s.open(t, method, payload[:prefix])
			// The guest cannot respond until the client FIN reaches it.
			guestDone := make(chan error, 1)
			go func() {
				got, err := io.ReadAll(p.guest)
				if err == nil && !bytes.Equal(got, payload) {
					err = fmt.Errorf("guest received corrupt payload (%d bytes)", len(got))
				}
				if err == nil {
					_, err = p.guest.Write(got)
				}
				p.guest.Close()
				guestDone <- err
			}()
			if _, err := p.client.Write(payload[prefix:]); err != nil {
				t.Fatal(err)
			}
			if err := p.client.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(p.reader)
			if guestErr := tcpTestWait(t, guestDone); guestErr != nil {
				t.Fatal(guestErr)
			}
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("client received %d bytes, want %d intact: %v", len(got), len(payload), err)
			}
			stats := s.result(t, TCPTunnelCloseNormal)
			if stats.BytesClientToGuest != int64(len(payload)) || stats.BytesGuestToClient != int64(len(payload)) {
				t.Fatalf("wrong binary transfer counts: %+v", stats)
			}
		})
	}
}

func TestTCPTunnelProxyHalfClose(t *testing.T) {
	for _, first := range []string{"client", "guest"} {
		t.Run(first, func(t *testing.T) {
			s := newTCPTestServer(t, TCPTunnelOptions{})
			target := &url.URL{Scheme: "http", Host: s.server.Listener.Addr().String()}
			transport := &http.Transport{DialContext: StreamDialContext(nil)}
			t.Cleanup(transport.CloseIdleConnections)
			gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r, finish := BindStreamIO(w, r)
				defer finish()
				w = BindUpgradeWriter(r.Context(), w)
				proxy := httputil.ReverseProxy{
					Rewrite:   func(p *httputil.ProxyRequest) { p.SetURL(target) },
					Transport: transport,
					ModifyResponse: func(resp *http.Response) error {
						PrepareStreamResponse(r.Context(), w, resp)
						return nil
					},
				}
				proxy.ServeHTTP(w, r)
			}))
			t.Cleanup(gateway.Close)

			const prefix, suffix, reply = "pipelined\x00", "request\xff", "final reply\x01"
			client, reader := s.dial(t, gateway, http.MethodGet, []byte(prefix))
			res, err := http.ReadResponse(reader, nil)
			if err != nil {
				t.Fatal(err)
			}
			if res.StatusCode != http.StatusSwitchingProtocols || res.Header.Get("Upgrade") != TCPTunnelUpgradeProtocol ||
				res.Header.Get(HeaderTCPTunnelVersion) != TCPTunnelProtocolVersion {
				t.Fatalf("unexpected upgrade: %s %v", res.Status, res.Header)
			}
			guest := s.accept(t)
			writeAndFIN := func(c *net.TCPConn, payload string) {
				t.Helper()
				if _, err := io.WriteString(c, payload); err != nil {
					t.Fatal(err)
				}
				if err := c.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			readToFIN := func(r io.Reader, want string) {
				t.Helper()
				got, err := io.ReadAll(r)
				if err != nil || string(got) != want {
					t.Fatalf("read %q, want %q before FIN: %v", got, want, err)
				}
			}
			if first == "guest" {
				// Receiving the guest FIN must not prevent later client writes.
				writeAndFIN(guest, reply)
				readToFIN(reader, reply)
			}
			writeAndFIN(client, suffix)
			readToFIN(guest, prefix+suffix)
			if first == "client" {
				// The guest only sends its reply after receiving the client FIN.
				writeAndFIN(guest, reply)
				readToFIN(reader, reply)
			}
			s.result(t, TCPTunnelCloseNormal)
		})
	}
}

func TestTCPTunnelRevocationDuringTraffic(t *testing.T) {
	s := newTCPTestServer(t, TCPTunnelOptions{})
	p := s.open(t, http.MethodGet, nil)
	guestDone, clientDone := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := io.Copy(p.guest, p.guest)
		guestDone <- err
	}()
	active := make(chan struct{})
	go func() {
		block := make([]byte, 4096)
		for i := 0; ; i++ {
			if _, err := p.client.Write(block); err != nil {
				clientDone <- err
				return
			}
			if _, err := io.ReadFull(p.reader, block); err != nil {
				clientDone <- err
				return
			}
			if i == 7 {
				close(active)
			}
		}
	}()
	tcpTestWait(t, active)
	if s.limiter.Active() != 1 {
		t.Fatal("live tunnel has no permit")
	}
	start := time.Now()
	s.revoke()
	stats := s.result(t, TCPTunnelCloseRevoked)
	clientErr, guestErr := tcpTestWait(t, clientDone), tcpTestWait(t, guestDone)
	if errors.Is(clientErr, os.ErrDeadlineExceeded) || errors.Is(guestErr, os.ErrDeadlineExceeded) || time.Since(start) >= time.Second ||
		stats.BytesClientToGuest < 8*4096 || stats.BytesGuestToClient < 8*4096 {
		t.Fatalf("revocation after %s: %+v, client=%v guest=%v", time.Since(start), stats, clientErr, guestErr)
	}
}

func TestTCPTunnelRevocationBackpressuredClient(t *testing.T) {
	s := newTCPTestServer(t, TCPTunnelOptions{})
	baseline := runtime.NumGoroutine()
	p := s.open(t, http.MethodGet, nil)
	if err := p.client.SetReadBuffer(4096); err != nil {
		t.Fatal(err)
	}
	if err := p.guest.SetWriteBuffer(32 << 10); err != nil {
		t.Fatal(err)
	}
	// No client reads after 101. Require a real blocked guest write, not a
	// fixed sleep or a guess at the host's combined TCP buffer capacity.
	chunk := make([]byte, 64<<10)
	stallBy := time.Now().Add(3 * time.Second)
	var sent int
	for {
		if time.Now().After(stallBy) {
			t.Fatal("guest never stopped making progress")
		}
		if err := p.guest.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		n, err := p.guest.Write(chunk)
		sent += n
		if err == nil || n > 0 && errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) || sent < len(chunk) || s.limiter.Active() != 1 {
			t.Fatalf("did not reach backpressure: sent=%d, error=%v, active=%d", sent, err, s.limiter.Active())
		}
		break
	}
	if err := p.guest.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	guestDone := make(chan error, 1)
	go func() {
		for {
			if _, err := p.guest.Write(chunk); err != nil {
				guestDone <- err
				return
			}
		}
	}()
	start := time.Now()
	s.revoke()
	stats := s.result(t, TCPTunnelCloseRevoked)
	guestErr := tcpTestWait(t, guestDone)
	_ = p.client.SetReadDeadline(start.Add(time.Second))
	_, clientErr := io.Copy(io.Discard, p.reader)
	if errors.Is(guestErr, os.ErrDeadlineExceeded) || errors.Is(clientErr, os.ErrDeadlineExceeded) || time.Since(start) >= time.Second ||
		stats.BytesGuestToClient == 0 || stats.BytesGuestToClient >= int64(sent) {
		t.Fatalf("stalled revocation after %s: sent=%d %+v, client=%v guest=%v", time.Since(start), sent, stats, clientErr, guestErr)
	}
	t.Logf("blocked after %d bytes; handler and flood joined in %s (goroutines before=%d after=%d)", sent, time.Since(start), baseline, runtime.NumGoroutine())
}

func TestTCPTunnelPermitCapacity(t *testing.T) {
	for _, maxConcurrent := range []int{0, -1} {
		if _, ok := NewTCPTunnelLimiter(maxConcurrent).Acquire(); ok {
			t.Fatalf("admitted with limit %d", maxConcurrent)
		}
	}
	limiter := NewTCPTunnelLimiter(2)
	release, ok := limiter.Acquire()
	if !ok || limiter.Limit() != 2 || limiter.Active() != 1 {
		t.Fatal("first permit not accounted for")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(release)
	}
	wg.Wait()
	if limiter.Active() != 0 {
		t.Fatalf("double release changed count to %d", limiter.Active())
	}
	var dials atomic.Int64
	s := newTCPTestServer(t, TCPTunnelOptions{
		Limiter: limiter,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	})
	first := s.open(t, http.MethodGet, nil)
	s.open(t, http.MethodPost, nil)
	if limiter.Active() != 2 {
		t.Fatalf("active=%d, want 2", limiter.Active())
	}
	start := time.Now()
	_, refused := s.dial(t, s.server, http.MethodGet, nil)
	response, err := http.ReadResponse(refused, nil)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	s.result(t, TCPTunnelCloseRejected)
	if response.StatusCode != 503 || dials.Load() != 2 || limiter.Active() != 2 || time.Since(start) >= time.Second {
		t.Fatalf("capacity response=%d dials=%d active=%d", response.StatusCode, dials.Load(), limiter.Active())
	}
	if err := first.client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	tcpTestEOF(t, first.guest)
	first.guest.Close()
	s.result(t, TCPTunnelCloseNormal)
	if limiter.Active() != 1 {
		t.Fatalf("active after close=%d", limiter.Active())
	}
	s.open(t, http.MethodGet, nil)
	if limiter.Active() != 2 || dials.Load() != 3 {
		t.Fatalf("permit not reused: active=%d dials=%d", limiter.Active(), dials.Load())
	}
	s.revoke()
	s.result(t, TCPTunnelCloseRevoked)
	s.result(t, TCPTunnelCloseRevoked)
	if limiter.Active() != 0 {
		t.Fatalf("active after revoke=%d", limiter.Active())
	}
}

func TestTCPTunnelTimeouts(t *testing.T) {
	const timeout = 80 * time.Millisecond
	for _, tc := range []struct {
		name string
		opts TCPTunnelOptions
	}{
		{"idle", TCPTunnelOptions{IdleTimeout: timeout}},
		{"unanswered FIN", TCPTunnelOptions{HalfCloseTimeout: timeout}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTCPTestServer(t, tc.opts)
			p := s.open(t, http.MethodGet, nil)
			if tc.opts.HalfCloseTimeout != 0 {
				if err := p.client.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				tcpTestEOF(t, p.guest)
			}
			if stats := s.result(t, TCPTunnelCloseIdleTimeout); stats.Duration < timeout {
				t.Fatalf("premature timeout: %+v", stats)
			}
			tcpTestEOF(t, p.client)
			tcpTestEOF(t, p.guest)
		})
	}
}

func TestTCPTunnelMaxBytes(t *testing.T) {
	s := newTCPTestServer(t, TCPTunnelOptions{MaxBytes: 10})
	p := s.open(t, http.MethodPost, []byte("request"))
	request := make([]byte, 7)
	if _, err := io.ReadFull(p.guest, request); err != nil || string(request) != "request" {
		t.Fatalf("guest received %q, %v", request, err)
	}
	if _, err := p.guest.Write([]byte("response")); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(p.reader)
	if err != nil || string(got) != "res" {
		t.Fatalf("expected three remaining bytes, got %q, %v", got, err)
	}
	stats := s.result(t, TCPTunnelCloseMaxBytes)
	if stats.BytesClientToGuest != 7 || stats.BytesGuestToClient != 3 {
		t.Fatalf("aggregate byte limit: %+v", stats)
	}
}
