package firecracker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
)

func TestVsockConfigAndPaths(t *testing.T) {
	for slot, want := range map[int]uint32{-1: 0, 0: 0, 1: 3, 32767: 32769, 32768: 0} {
		if got, err := SlotGuestCID(slot); got != want || (err != nil) != (want == 0) {
			t.Errorf("slot %d: got %d, %v", slot, got, err)
		}
	}
	cfg := VsockConfig{GuestCID: VsockAnyCID - 1, UDSPath: JailVsockSock, VsockID: "envd-1"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, cid := range []uint32{0, 1, 2, VsockAnyCID} {
		bad := cfg
		bad.GuestCID = cid
		if bad.Validate() == nil {
			t.Errorf("accepted CID %d", cid)
		}
		if _, err := NewVsockMux(cfg.UDSPath, cid); err == nil {
			t.Errorf("mux accepted CID %d", cid)
		}
	}
	for _, id := range []string{"a b", "a\x00", "\tx", "a\n", "a\u00a0b", "a\x7f"} {
		bad := cfg
		bad.VsockID = id
		if bad.Validate() == nil {
			t.Errorf("accepted vsock ID %q", id)
		}
	}
	for _, path := range []string{"", "relative", "/", "/run/", "/run/./s", "/run//s", "/run/../s", "/run/\x00"} {
		bad := cfg
		bad.UDSPath = path
		if bad.Validate() == nil {
			t.Errorf("accepted socket path %q", path)
		}
		if _, err := NewVsockMux(path, 3); err == nil {
			t.Errorf("mux accepted %q", path)
		}
		if _, err := HostVsockUDSPath(path, "vm"); err == nil {
			t.Errorf("accepted state directory %q", path)
		}
	}
	if got, err := HostVsockUDSPath("/state", "vm-1"); err != nil || got != "/state/vms/vm-1/root/vsock/vsock.sock" {
		t.Fatalf("host socket: %q, %v", got, err)
	}
	for _, id := range []string{"", "../vm", "a/b", "-vm", strings.Repeat("a", 65)} {
		if _, err := HostVsockUDSPath("/state", id); err == nil {
			t.Errorf("accepted VM ID %q", id)
		}
	}
	for _, port := range []uint32{0, VsockPortAny} {
		var op *net.OpError
		if _, err := DialVsockContext(t.Context(), JailVsockSock, port, 0); err == nil || errors.As(err, &op) {
			t.Errorf("invalid port reached dial: %v", err)
		}
	}
}

// Pin the fixture directory independently of the code under test.
func shortTestUDS(t *testing.T, path string) string {
	t.Helper()
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dir.Close() })
	return fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), filepath.Base(path))
}

func listenTestUDS(t *testing.T, path string) net.Listener {
	t.Helper()
	ln, err := net.Listen("unix", shortTestUDS(t, path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func serveVsockHTTP(t *testing.T, ln net.Listener, h http.Handler) {
	t.Helper()
	srv := &http.Server{Handler: h}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		srv.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve: %v", err)
		}
	})
}

func readVsockConnect(c net.Conn, port uint32) error {
	want := fmt.Sprintf("CONNECT %d\n", port)
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(c, buf); err != nil {
		return err
	}
	if string(buf) != want {
		return fmt.Errorf("got %q, want %q", buf, want)
	}
	return nil
}

func serveVsockPeer(t *testing.T, path string, handle func(net.Conn)) {
	t.Helper()
	ln := listenTestUDS(t, path)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			t.Errorf("accept: %v", err)
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		if err := readVsockConnect(c, DefaultEnvdVsockPort); err != nil {
			t.Errorf("handshake: %v", err)
			return
		}
		handle(c)
	}()
	t.Cleanup(func() { ln.Close(); <-done })
}

func TestVsockPipelinedPayloadAndHalfClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), VsockSocketName)
	serveVsockPeer(t, path, func(c net.Conn) {
		if _, err := c.Write([]byte("OK 4294967294\nhello")); err != nil {
			t.Error(err)
			return
		}
		if b, err := io.ReadAll(c); err != nil || string(b) != "request" {
			t.Errorf("read through half-close: %q, %v", b, err)
		}
		io.WriteString(c, "reply")
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c, err := DialVsockContext(ctx, path, DefaultEnvdVsockPort, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cancel() // The completed stream no longer belongs to the dial context.
	if c.HostPort() != 4294967294 || c.GuestPort() != 49983 || c.LocalAddr().Network() != "vsock" || c.LocalAddr().String() != "2:4294967294" {
		t.Fatalf("unexpected stream addresses: %v -> %v", c.LocalAddr(), c.RemoteAddr())
	}
	var buf [5]byte
	if _, err := io.ReadFull(c, buf[:]); err != nil || string(buf[:]) != "hello" {
		t.Fatalf("pipelined bytes: %q, %v", buf, err)
	}
	if _, err := io.WriteString(c, "request"); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(c); err != nil || string(b) != "reply" {
		t.Fatalf("reply after CloseWrite: %q, %v", b, err)
	}
	if err := c.CloseRead(); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := c.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

func TestVsockMalformedBanners(t *testing.T) {
	for _, banner := range []string{"", "ERR\n", "OK\n", "OK \n", "OK 0\n", "OK 01\n", "OK -1\n", "OK +1\n", "OK 123abc\n", "OK 123 \n", "OK 123\r\n", "OK 4294967295\n", "OK 99999999999\n", "OK " + strings.Repeat("1", 33)} {
		t.Run(fmt.Sprintf("%q", banner), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), VsockSocketName)
			serveVsockPeer(t, path, func(c net.Conn) {
				if banner == "" {
					return
				}
				if _, err := io.WriteString(c, banner); err != nil {
					t.Error(err)
				}
				// Keep the stream open: an overlong line must fail without EOF.
				if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("rejected stream left open: %v", err)
				}
			})
			c, err := DialVsockContext(t.Context(), path, DefaultEnvdVsockPort, time.Second)
			if c != nil {
				c.Close()
			}
			if c != nil || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("banner %q: %v, %v", banner, c, err)
			}
		})
	}
}

func TestVsockHandshakeCancellation(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"context deadline", context.DeadlineExceeded}, {"cancel", context.Canceled},
		{"handshake deadline", os.ErrDeadlineExceeded}, {"mux close", net.ErrClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), VsockSocketName)
			started := make(chan struct{})
			serveVsockPeer(t, path, func(c net.Conn) {
				io.WriteString(c, "OK ")
				close(started)
				// Cancellation can race the read of the partial banner.
				if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
					t.Errorf("expected peer shutdown, got %v", err)
				}
			})
			timeout := time.Duration(0)
			if tc.want == os.ErrDeadlineExceeded {
				timeout = 150 * time.Millisecond
			}
			m, err := NewVsockMux(path, 3, WithVsockHandshakeTimeout(timeout))
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.want == context.DeadlineExceeded {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 150*time.Millisecond)
				defer stop()
			}
			result := make(chan error, 1)
			go func() {
				_, err := m.DialContext(ctx, DefaultEnvdVsockPort)
				result <- err
			}()
			select {
			case <-started:
			case err := <-result:
				t.Fatalf("dial ended before CONNECT: %v", err)
			}
			start := time.Now()
			switch tc.want {
			case context.Canceled:
				cancel()
			case net.ErrClosed:
				m.Close()
			}
			if err := <-result; !errors.Is(err, tc.want) || time.Since(start) > time.Second {
				t.Fatalf("dial returned %v after %s, want prompt %v", err, time.Since(start), tc.want)
			}
		})
	}
}

// Present Firecracker's handshake to the transport, then give the untouched
// stream to net/http. Observe the pooled socket from the server side.
type vsockHTTPListener struct {
	net.Listener
	dials       atomic.Int32
	firstClosed chan struct{}
}

type firstVsockStream struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *firstVsockStream) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (l *vsockHTTPListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if err = readVsockConnect(c, 50001); err == nil {
		_, err = io.WriteString(c, "OK 12345\n")
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	if l.dials.Add(1) == 1 {
		return &firstVsockStream{Conn: c, closed: l.firstClosed}, nil
	}
	return c, nil
}

func TestVsockHTTPTransportReusesConnectionsUntilMuxClose(t *testing.T) {
	if VsockEnvdURL(0) != "http://vsock:49983" {
		t.Fatal("wrong default envd URL")
	}
	path := filepath.Join(t.TempDir(), VsockSocketName)
	ln := &vsockHTTPListener{Listener: listenTestUDS(t, path), firstClosed: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 || r.Header.Get("Accept-Encoding") != "" {
			t.Errorf("unexpected request: %s, %v", r.Proto, r.Header)
		}
		io.WriteString(w, "healthy")
	})
	serveVsockHTTP(t, ln, mux)
	m, err := NewVsockMux(path, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	client := &http.Client{Transport: m.NewHTTPTransport(), Timeout: 3 * time.Second}
	url := VsockEnvdURL(50001) + "/health"
	get := func() {
		resp, err := client.Get(url)
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil || resp.ProtoMajor != 1 || resp.StatusCode != 200 || string(b) != "healthy" {
			t.Errorf("response: %s %s %q, %v", resp.Proto, resp.Status, b, err)
		}
	}
	get()
	get()
	if n := ln.dials.Load(); n != 1 {
		t.Fatalf("sequential requests used %d connections", n)
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(get)
	}
	wg.Wait()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ln.firstClosed:
	case <-time.After(time.Second):
		t.Fatal("pooled connection survived mux close")
	}
	if _, err := client.Get(url); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("request after close: %v", err)
	}
}

func TestVsockMuxClose(t *testing.T) {
	dir := filepath.Join(t.TempDir(), strings.Repeat("d", 120))
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, VsockSocketName)
	serveVsockPeer(t, path, func(c net.Conn) {
		io.WriteString(c, "OK 8192\n")
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("outbound peer shutdown: %v", err)
		}
	})
	m, err := NewVsockMux(path, 31)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	out, err := m.DialContext(t.Context(), DefaultEnvdVsockPort)
	if err != nil {
		t.Fatal(err)
	}
	if out.RemoteAddr() != (VsockAddr{31, 49983}) || out.LocalAddr() != (VsockAddr{2, 8192}) {
		t.Fatalf("outbound addresses: %v -> %v", out.LocalAddr(), out.RemoteAddr())
	}
	blocked := make(chan error, 1)
	go func() { _, err := out.Read(make([]byte, 1)); blocked <- err }()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := m.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	select {
	case err := <-blocked:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("blocked read: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("mux close left a blocked read")
	}
	if _, err := m.DialContext(t.Context(), 1); !errors.Is(err, net.ErrClosed) {
		t.Errorf("dial after close: %v", err)
	}
}

func TestAirGappedEligibility(t *testing.T) {
	resolve := func(c egress.Ceiling, r egress.Request) egress.Captured {
		t.Helper()
		c.Version = egress.SchemaVersion
		p, err := egress.Resolve(c, r)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	on, off := true, false
	deny := egress.Ceiling{Mode: egress.Deny}
	native := egress.Request{Native: &egress.Selection{Mode: egress.Deny}}
	pure := resolve(deny, native)
	for _, spec := range []AirGappedSpec{
		{Policy: pure}, {Policy: pure, GuestPorts: []int{49983, 49983}},
		{Policy: resolve(deny, egress.Request{})}, {Policy: resolve(deny, egress.Request{Internet: &off})},
	} {
		if ok, reason := ClassifyAirGapped(spec); !ok || !AirGappedEligibility(spec) {
			t.Fatalf("pure deny rejected: %s", reason)
		}
	}
	prefix := netip.MustParsePrefix("203.0.113.7/32")
	rules := []egress.Rule{{CIDR: prefix, Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}
	dns := []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	domains := egress.Ceiling{Mode: egress.Allowlist, DNSServers: dns, Domains: []egress.DomainRule{{Domain: "*.example.org", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}}
	domain := resolve(domains, egress.Request{AllowDomains: []string{"api.example.org"}})
	domainDeny := resolve(domains, egress.Request{Internet: &on, DenyDomains: []string{"private.example.org"}})
	broker, err := egress.WithBrokerHosts(domain, []string{"api.example.org"})
	if err != nil || len(domainDeny.DomainDeny) == 0 || len(broker.BrokerHosts) == 0 {
		t.Fatalf("invalid domain fixtures: %v", err)
	}
	tampered := pure
	tampered.CeilingDigest = strings.Repeat("a", 64)
	allow := egress.Ceiling{Mode: egress.Allow}
	cases := map[string]AirGappedSpec{
		"zero": {}, "tampered": {Policy: tampered},
		"allow":            {Policy: resolve(allow, egress.Request{Native: &egress.Selection{Mode: egress.Allow}})},
		"empty allowlist":  {Policy: resolve(deny, egress.Request{Native: &egress.Selection{Mode: egress.Allowlist}})},
		"CIDR allowlist":   {Policy: resolve(allow, egress.Request{Native: &egress.Selection{Mode: egress.Allowlist, Rules: rules}})},
		"allowOut":         {Policy: resolve(allow, egress.Request{AllowOut: []netip.Prefix{prefix}})},
		"denyOut":          {Policy: resolve(deny, egress.Request{DenyOut: []netip.Prefix{prefix}})},
		"NetworkPresent":   {Policy: resolve(deny, egress.Request{NetworkPresent: true})},
		"domain allowlist": {Policy: domain}, "DomainDeny": {Policy: domainDeny},
		"domain selector":  {Policy: resolve(deny, egress.Request{DenyDomains: []string{"private.example.org"}})},
		"DNS":              {Policy: resolve(egress.Ceiling{Mode: egress.Allowlist, Rules: rules, DNSServers: dns}, egress.Request{Internet: &on})},
		"DNSNeeded":        {Policy: pure, DNSNeeded: true},
		"CredentialRoutes": {Policy: resolve(egress.Ceiling{Mode: egress.Deny, CredentialRoutes: []string{"route"}}, egress.Request{CredentialRoutes: []string{"route"}})},
		"BrokerHosts":      {Policy: broker}, "CredentialBrokerPorts": {Policy: pure, CredentialBrokerPorts: []uint16{18080}},
		"Infrastructure":   {Policy: resolve(egress.Ceiling{Mode: egress.Deny, Infrastructure: rules}, egress.Request{Infrastructure: rules})},
		"HostStoragePorts": {Policy: pure, HostStoragePorts: []uint16{9000}},
		"IPv6":             {Policy: resolve(egress.Ceiling{Mode: egress.Deny, IPv6: egress.IPv6{Enabled: true}}, native)},
		"PublicAppPorts":   {Policy: pure, PublicAppPorts: []int{80}}, "TCPPorts": {Policy: pure, TCPPorts: []uint16{80}},
		"non-envd guest port": {Policy: pure, GuestPorts: []int{49983, 22}},
	}
	for name, spec := range cases {
		t.Run(name, func(t *testing.T) {
			if ok, reason := ClassifyAirGapped(spec); ok || reason == "" || AirGappedEligibility(spec) {
				t.Errorf("got eligible=%v reason=%q", ok, reason)
			}
		})
	}
}
