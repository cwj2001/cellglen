package egressbroker

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/klauspost/compress/zstd"
)

const protocolHost = "api.example.com"

func protocolOptions(upstream *httptest.Server) Options {
	return Options{
		Resolver: IPResolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
		}),
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		},
	}
}

func protocolGrant() AuthGrant {
	return AuthGrant{SandboxID: "sandbox-a", Owner: core.ExecutionOwner{Generation: 1}, PolicyDigest: "policy-a",
		ExpiresAt: time.Now().Add(time.Minute), DynamicRoutes: []DynamicRoute{{Host: protocolHost,
			Headers: map[string][]byte{"X-Flag": []byte("true")}, SecretHeaders: []string{}}}}
}

func protocolSlot(t *testing.T, b *Broker, grant AuthGrant) (*http.Client, *SlotBrokerListener) {
	t.Helper()
	t.Cleanup(b.Close)
	ca, err := GenerateEphemeralCA(grant.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.Close)
	grant.CA = ca
	auth := func(context.Context) (AuthGrant, error) {
		g := grant
		g.DynamicRoutes = CloneDynamicRoutes(grant.DynamicRoutes)
		return g, nil
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	ln, err := ListenSlot(SlotBrokerListenerConfig{ListenAddr: netip.AddrPortFrom(loopback, 0), PinnedPeer: loopback,
		TLSConfig: b.TLSConfigForSlot(auth), Handler: b.HandlerForSlot(auth), MaxInFlight: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	client := newGuestTLSClient(t, ln.Addr(), ca.CertPEM())
	client.Timeout = 5 * time.Second
	return client, ln
}

type observedConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *observedConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func TestDynamicConnectionsRespectGrantAndRetirement(t *testing.T) {
	upstream, _, ca := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.RemoteAddr)
	}))
	opts := protocolOptions(upstream)
	dial := opts.DialContext
	opened := make(chan *observedConn, 8)
	opts.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		tracked := &observedConn{Conn: conn, closed: make(chan struct{})}
		opened <- tracked
		return tracked, nil
	}
	b, err := NewBroker(Config{DynamicCAFile: ca}, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	g := protocolGrant()
	request := func(g AuthGrant, status int) string {
		t.Helper()
		g.DynamicRoutes = CloneDynamicRoutes(g.DynamicRoutes)
		r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
		r.Host = protocolHost
		r.TLS = &tls.ConnectionState{HandshakeComplete: true, ServerName: protocolHost}
		w := httptest.NewRecorder()
		b.HandlerForSlot(func(context.Context) (AuthGrant, error) { return g, nil }).ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body.String())
		}
		return w.Body.String()
	}
	remote := request(g, 200)
	first := <-opened
	if remote != request(g, 200) {
		t.Fatal("same live policy lost its upstream connection")
	}
	other := g
	other.SandboxID = "sandbox-b"
	other.DeniedPrefixes = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	request(other, 403)
	other.DeniedPrefixes = nil
	other.PolicyDigest = "different-policy"
	if remote == request(other, 200) {
		t.Fatal("sandbox reused a foreign connection")
	}
	second := <-opened
	changed := g
	changed.PolicyDigest = "policy-b"
	if remote == request(changed, 200) {
		t.Fatal("policy change retained connection")
	}
	third := <-opened
	changed = g
	changed.Owner.Generation++
	if remote == request(changed, 200) {
		t.Fatal("new generation retained connection")
	}
	fourth := <-opened
	b.RetireSandbox(g.SandboxID)
	for _, c := range []*observedConn{first, third, fourth} {
		select {
		case <-c.closed:
		case <-time.After(time.Second):
			t.Fatal("idle connection survived retirement")
		}
	}
	select {
	case <-second.closed:
		t.Fatal("unrelated sandbox retired")
	default:
	}
	if remote == request(g, 200) {
		t.Fatal("retired grant reused its old connection")
	}
	replacement := <-opened
	for i := range MaxDynamicPoolEntries - 3 {
		b.dynamicClientFor(AuthGrant{SandboxID: strconv.Itoa(i)})
	}
	b.dynamicClientFor(other) // Keep B, evict the older denied entry and then A.
	b.dynamicClientFor(AuthGrant{SandboxID: "next"})
	b.dynamicClientFor(AuthGrant{SandboxID: "last"})
	select {
	case <-replacement.closed:
	case <-time.After(time.Second):
		t.Fatal("LRU did not close the evicted pool")
	}
	select {
	case <-second.closed:
		t.Fatal("LRU evicted a recently used pool")
	default:
	}
}

func TestDynamicHTTP2PerStreamPolicyAndRevocation(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstreamDone := make(chan struct{})
	upstream, _, ca := startProtocolUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		if r.ProtoMajor != 2 {
			t.Errorf("upstream protocol: %s", r.Proto)
		}
		if r.URL.Path == "/stream" {
			defer close(upstreamDone)
			io.WriteString(w, "open")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		w.WriteHeader(204)
	}), true)
	b, err := NewBroker(Config{EnableDynamicHTTP2: true, DynamicCAFile: ca}, protocolOptions(upstream))
	if err != nil {
		t.Fatal(err)
	}
	g := protocolGrant()
	streamCtx, revoke := context.WithCancel(t.Context())
	defer revoke()
	g.StreamCtx = streamCtx
	client, _ := protocolSlot(t, b, g)
	client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
	var first net.Conn
	do := func(path, host string, status int) *http.Response {
		t.Helper()
		var conn net.Conn
		ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { conn = info.Conn }})
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+protocolHost+path, nil)
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != status || resp.ProtoMajor != 2 || conn == nil || first != nil && first != conn {
			t.Fatalf("unexpected multiplexed %s status %d on %s", path, resp.StatusCode, resp.Proto)
		}
		first = conn
		return resp
	}
	active := do("/stream", protocolHost, 200)
	defer active.Body.Close()
	do("/", "other.example.com", 403).Body.Close()
	do("/", protocolHost, 204).Body.Close()
	revoke()
	if _, err := io.ReadAll(active.Body); err == nil {
		t.Fatal("revoked HTTP/2 stream completed successfully")
	}
	select {
	case <-upstreamDone:
	case <-time.After(time.Second):
		t.Fatal("upstream stream survived revocation")
	}
	do("/", protocolHost, 403).Body.Close()
	if upstreamCalls.Load() != 2 {
		t.Fatalf("unauthorized stream reached upstream: %d requests", upstreamCalls.Load())
	}
}

func TestTier2HTTP2Substitution(t *testing.T) {
	const first, second = `first "?#`, `second+&=`
	const guestURI = "/h2/" + accountA + "?key=" + accountA + "&key=" + accountB + "&keep=ok"
	const wireURI = "/h2/first%20%22%3F%23?key=first+%22%3F%23&key=second%2B%26%3D&keep=ok"
	const guestJSON = `{"tokens":["` + accountA + `","` + accountB + `"],"keep":"ok"}`
	const wireJSON = `{"tokens":["first \"?#","second+&="],"keep":"ok"}`

	upstream, _, ca := startProtocolUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		token := r.Header.Get("X-Token")
		if r.ProtoMajor != 2 || r.Method != http.MethodPost {
			t.Errorf("upstream request used %s %s, want HTTP/2 POST", r.Proto, r.Method)
		}
		if r.RequestURI != wireURI || token != first+"; "+second {
			t.Error("HTTP/2 path, query or header substitution did not match the expected wire values")
		}
		if string(body) != wireJSON || r.ContentLength != int64(len(wireJSON)) {
			t.Error("HTTP/2 JSON substitution or content length did not match the expected wire values")
		}
		w.Header().Set("X-Echo", token)
		fmt.Fprintf(w, "%s\n%s", r.RequestURI, body)
	}), true)
	b, err := NewBroker(Config{EnableDynamicHTTP2: true, DynamicCAFile: ca}, protocolOptions(upstream))
	if err != nil {
		t.Fatal(err)
	}
	g := protocolGrant()
	g.DynamicRoutes[0].Substitutions = []PlaceholderSubstitution{
		{Placeholder: accountA, Secret: []byte(first), Surfaces: []PlaceholderSurface{SurfaceHeader, SurfaceQuery, SurfacePath, SurfaceBody}, HeaderNames: []string{"X-Token"}, QueryParams: []string{"key"}, Methods: []string{http.MethodPost}, PathPrefixes: []string{"/h2/"}},
		{Placeholder: accountB, Secret: []byte(second), Surfaces: []PlaceholderSurface{SurfaceHeader, SurfaceQuery, SurfaceBody}, HeaderNames: []string{"X-Token"}, QueryParams: []string{"key"}},
	}
	client, _ := protocolSlot(t, b, g)
	client.Transport.(*http.Transport).ForceAttemptHTTP2 = true

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+protocolHost+guestURI, strings.NewReader(guestJSON))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Token", accountA+"; "+accountB)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK {
		t.Fatalf("guest response: %s %s, want HTTP/2 200", resp.Proto, resp.Status)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	const redactedBody = "/h2/[REDACTED]?key=[REDACTED]&key=[REDACTED]&keep=ok\n" + `{"tokens":["[REDACTED]","[REDACTED]"],"keep":"ok"}`
	if resp.Header.Get("X-Echo") != "[REDACTED]; [REDACTED]" || string(body) != redactedBody {
		t.Fatal("HTTP/2 echo did not redact both credentials while preserving unrelated data")
	}
}

func encodeProtocolBody(t *testing.T, codec string, raw []byte) []byte {
	t.Helper()
	var dst bytes.Buffer
	var w io.WriteCloser
	switch codec {
	case "gzip", "x-gzip":
		w = gzip.NewWriter(&dst)
	case "deflate":
		w, _ = flate.NewWriter(&dst, flate.DefaultCompression)
	case "zlib":
		w = zlib.NewWriter(&dst)
	case "zstd":
		w, _ = zstd.NewWriter(&dst, zstd.WithEncoderConcurrency(1))
	default:
		return raw
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return dst.Bytes()
}

func TestBoundedCompressedRedaction(t *testing.T) {
	const credential = "example-value"
	const accept = "gzip, deflate;q=0.5, zstd, identity"
	for _, tc := range []struct {
		codec, encoding        string
		invalid, bomb, corrupt bool
		limit                  int64
	}{
		{codec: "gzip", encoding: "gzip"}, {codec: "x-gzip", encoding: "x-gzip"},
		{codec: "deflate", encoding: "deflate"}, {codec: "zlib", encoding: "deflate"},
		{codec: "zstd", encoding: "zstd"}, {codec: "none"}, {codec: "identity", encoding: "identity"},
		{codec: "br", encoding: "br", invalid: true}, {codec: "stack", encoding: "gzip, br", invalid: true},
		{codec: "duplicate", encoding: "gzip", invalid: true}, {codec: "gzip", encoding: "gzip", corrupt: true},
		{codec: "zstd", encoding: "zstd", bomb: true}, {codec: "deflate", encoding: "deflate", limit: 8},
	} {
		t.Run(fmt.Sprintf("%s-limit%d-bomb%t-corrupt%t", tc.codec, tc.limit, tc.bomb, tc.corrupt), func(t *testing.T) {
			plain := []byte(`{"value":"` + credential + `","ok":true,"n":1}`)
			if tc.bomb {
				plain = bytes.Repeat(plain, 4096)
			}
			payload := encodeProtocolBody(t, tc.codec, plain)
			if tc.corrupt {
				payload[len(payload)-1] ^= 1
			}
			upstream, _, ca := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Accept-Encoding") != accept || r.Header.Get("Authorization") != "Bearer "+credential {
					t.Error("unexpected upstream negotiation or missing credential")
				}
				if tc.encoding != "" {
					w.Header().Set("Content-Encoding", tc.encoding)
				}
				if tc.codec == "duplicate" {
					w.Header().Add("Content-Encoding", "gzip")
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
				w.Header().Set("X-Echo", credential)
				w.Write(payload)
			}))
			b, err := NewBroker(Config{AllowCompressedUpstream: true, DynamicCAFile: ca, MaxDecompressedBodyBytes: tc.limit}, protocolOptions(upstream))
			if err != nil {
				t.Fatal(err)
			}
			client := wiringGuest(t, b, DynamicRoute{Host: protocolHost, Headers: map[string][]byte{"Authorization": []byte("Bearer " + credential), "X-Flag": []byte("true"), "X-Count": []byte("1")}, SecretHeaders: []string{"authorization"}})
			req, _ := http.NewRequest("GET", "https://"+protocolHost, nil)
			req.Header.Set("Accept-Encoding", accept+", br, *")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, readErr := io.ReadAll(resp.Body)
			if bytes.Contains(body, []byte(credential)) || strings.Contains(resp.Header.Get("X-Echo"), credential) {
				t.Fatal("plaintext credential leaked")
			}
			if tc.invalid {
				if resp.StatusCode != 502 || !bytes.Contains(body, []byte("upstream_error")) {
					t.Fatalf("unexpected encoding accepted: %d", resp.StatusCode)
				}
				return
			}
			if resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != "" || resp.ContentLength != -1 || resp.Header.Get("X-Echo") != "[REDACTED]" {
				t.Fatalf("invalid redacted framing: %d", resp.StatusCode)
			}
			if tc.bomb || tc.limit != 0 || tc.corrupt {
				if readErr == nil || len(body) > 64<<10 {
					t.Fatalf("invalid upstream not aborted: %d bytes, %v", len(body), readErr)
				}
			} else if readErr != nil || string(body) != `{"value":"[REDACTED]","ok":true,"n":1}` {
				t.Fatalf("incorrect decoded response: %q, %v", body, readErr)
			}
		})
	}
	for _, cfg := range []Config{{MaxDecompressedBodyBytes: -1}, {MaxDecompressedBodyBytes: 129 << 20}, {MaxDecompressionRatio: -1}} {
		if _, err := NormalizeConfig(cfg); err == nil {
			t.Fatal("invalid decoder bound accepted")
		}
	}
}

func TestUnredactedCompressedPassThrough(t *testing.T) {
	payload := encodeProtocolBody(t, "gzip", []byte("unchanged"))
	upstream, _, ca := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "gzip" {
			t.Error("lost guest encoding preference")
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(payload)
	}))
	b, err := NewBroker(Config{DynamicCAFile: ca}, protocolOptions(upstream))
	if err != nil {
		t.Fatal(err)
	}
	client := wiringGuest(t, b, DynamicRoute{Host: protocolHost, Headers: map[string][]byte{"Accept": []byte("application/json")}, SecretHeaders: []string{}})
	req, _ := http.NewRequest("GET", "https://"+protocolHost, nil)
	req.Header.Set("Accept-Encoding", "gzip, br")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil || !bytes.Equal(got, payload) || resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatal("opaque response was transformed")
	}
}

func TestTier2WebSocketSubstitution(t *testing.T) {
	const secret = "socket #?"
	const wireURI = "/ws/socket%20%23%3F?ticket=ticket%2B%26%3D"
	const key, accept = "dGhlIHNhbXBsZSBub25jZQ==", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	const timeout = 5 * time.Second

	// RFC 6455 text and normal-close frames: client frames use mask 01 02 03 04.
	const greeting = "\x81\x05ready"
	steps := []struct{ client, server string }{
		{"\x81\x84\x01\x02\x03\x04qkmc", "\x81\x04pong"},         // "ping" -> "pong"
		{"\x88\x82\x01\x02\x03\x04\x02\xea", "\x88\x02\x03\xe8"}, // close code 1000
	}
	readFrame := func(r io.Reader, want string) error {
		got := make([]byte, len(want))
		if _, err := io.ReadFull(r, got); err != nil {
			return err
		}
		if string(got) != want {
			return fmt.Errorf("unexpected frame: %x, want %x", got, want)
		}
		return nil
	}
	upstream, _, ca := startProtocolUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Proto != "HTTP/1.1" || r.Method != http.MethodGet || r.Header.Get("Upgrade") != "websocket" ||
			r.Header.Get("Sec-WebSocket-Key") != key || r.Header.Get("Sec-WebSocket-Version") != "13" {
			t.Error("invalid upstream WebSocket upgrade request")
		}
		token := r.Header.Get("X-Token")
		if r.RequestURI != wireURI || token != secret {
			t.Error("WebSocket path, query or header substitution did not match the expected wire values")
		}
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
			t.Error(err)
			return
		}
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\nX-Echo: %s; %s\r\n\r\n%s",
			accept, token, r.RequestURI, greeting)
		if err := rw.Flush(); err != nil {
			t.Error(err)
			return
		}
		for _, step := range steps {
			if err := readFrame(rw, step.client); err != nil {
				t.Errorf("upstream read: %v", err)
				return
			}
			if _, err := io.WriteString(c, step.server); err != nil {
				t.Errorf("upstream write: %v", err)
				return
			}
		}
	}), true)

	b, err := NewBroker(Config{DynamicCAFile: ca, EnableDynamicHTTP2: true, AllowDynamicWebSockets: true}, protocolOptions(upstream))
	if err != nil {
		t.Fatal(err)
	}
	g := protocolGrant()
	g.DynamicRoutes[0].Substitutions = []PlaceholderSubstitution{
		{Placeholder: accountA, Secret: []byte(secret), Surfaces: []PlaceholderSurface{SurfaceHeader, SurfacePath},
			HeaderNames: []string{"X-Token"}, Methods: []string{http.MethodGet}, PathPrefixes: []string{"/ws/"}},
		{Placeholder: accountB, Secret: []byte("ticket+&="), Surfaces: []PlaceholderSurface{SurfaceQuery}, QueryParams: []string{"ticket"}},
	}
	client, ln := protocolSlot(t, b, g)
	tlsConfig := client.Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsConfig.ServerName = protocolHost
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", ln.Addr().String(), tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(c, "GET /ws/%s?ticket=%s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nX-Token: %s\r\n\r\n",
		accountA, accountB, protocolHost, key, accountA); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(c)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Upgrade") != "websocket" ||
		!strings.EqualFold(resp.Header.Get("Connection"), "upgrade") || resp.Header.Get("Sec-WebSocket-Accept") != accept {
		t.Fatalf("invalid WebSocket upgrade response: %s", resp.Status)
	}
	if resp.Header.Get("X-Echo") != "[REDACTED]; /ws/[REDACTED]?ticket=[REDACTED]" {
		t.Fatal("WebSocket 101 echo did not redact header, path and query credentials")
	}
	if err := readFrame(reader, greeting); err != nil {
		t.Fatalf("guest greeting: %v", err)
	}
	for _, step := range steps {
		if _, err := io.WriteString(c, step.client); err != nil {
			t.Fatal(err)
		}
		if err := readFrame(reader, step.server); err != nil {
			t.Fatalf("guest read: %v", err)
		}
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatalf("guest connection did not close cleanly after the close handshake: %v", err)
	}
}

func TestWebSocketHandshakeAndRevocation(t *testing.T) {
	for _, mode := range []string{"dynamic", "named", "disabled", "invalid-key", "bad-upstream", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			const secret = "fixture-value"
			closed := make(chan struct{})
			upstream, _, ca := startProtocolUpstream(t, t.TempDir(), "ca.pem", []string{protocolHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(closed)
				if !isWebSocketUpgrade(r) || r.Header.Get("X-Key") != secret || r.Header.Get("Proxy-Test") != "" {
					t.Error("upstream handshake not pinned and filtered")
				}
				c, rw, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer c.Close()
				upgrade := "websocket"
				if mode == "bad-upstream" {
					upgrade = "other"
				}
				fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\nX-Echo: %s\r\nX-FiXTuRe-VaLuE: unexpected\r\n\r\n", upgrade, secret)
				rw.Flush()
				io.Copy(c, rw.Reader)
			}), true)
			cfg := Config{DynamicCAFile: ca, EnableDynamicHTTP2: true, AllowDynamicWebSockets: mode != "disabled" && mode != "named"}
			g := protocolGrant()
			g.DynamicRoutes[0].Headers["X-Key"] = []byte(secret)
			g.DynamicRoutes[0].SecretHeaders = []string{"x-key"}
			if mode == "named" {
				cfg.Routes = []CredentialRouteConfig{{Name: "socket", Origin: "https://" + protocolHost, HeaderName: "X-Key", SecretFile: writeSecretFile(t, t.TempDir(), "key", secret, 0600), AllowWebSockets: true, CAFile: ca}}
				g.AllowedRoutes = []string{"socket"}
			}
			b, err := NewBroker(cfg, protocolOptions(upstream))
			if err != nil {
				t.Fatal(err)
			}
			stream, revoke := context.WithCancel(t.Context())
			defer revoke()
			g.StreamCtx = stream
			if mode == "expiry" {
				g.ExpiresAt = time.Now().Add(time.Second)
			}
			client, ln := protocolSlot(t, b, g)
			ccfg := client.Transport.(*http.Transport).TLSClientConfig.Clone()
			ccfg.ServerName = protocolHost
			c, err := tls.Dial("tcp", ln.Addr().String(), ccfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(4 * time.Second))
			key := base64.StdEncoding.EncodeToString(make([]byte, 16))
			if mode == "invalid-key" {
				key = "invalid"
			}
			fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nProxy-Test: discard\r\nX-Key: guest\r\n\r\n", protocolHost, key)
			reader := bufio.NewReader(c)
			resp, err := http.ReadResponse(reader, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			switch mode {
			case "disabled", "invalid-key":
				if resp.StatusCode != 403 {
					t.Fatalf("invalid upgrade status %d", resp.StatusCode)
				}
				return
			case "bad-upstream":
				if resp.StatusCode != 502 {
					t.Fatalf("invalid upstream upgrade status %d", resp.StatusCode)
				}
				return
			}
			if resp.StatusCode != 101 || resp.Header.Get("X-Echo") != "[REDACTED]" ||
				resp.Header.Get("X-Fixture-Value") != "" || resp.Header.Get("Upgrade") != "websocket" {
				t.Fatalf("invalid upgrade status or leaked handshake: %d", resp.StatusCode)
			}
			if mode == "named" {
				frame := []byte{0x82, 0x81, 1, 2, 3, 4, 5}
				if _, err := c.Write(frame); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(frame))
				if _, err := io.ReadFull(reader, got); err != nil || !bytes.Equal(got, frame) {
					t.Fatalf("frame echo: %v", err)
				}
			}
			if mode != "expiry" {
				revoke()
			}
			if _, err := reader.ReadByte(); err == nil {
				t.Fatal("guest socket still open")
			} else if e, ok := err.(net.Error); ok && e.Timeout() {
				t.Fatal("guest socket was not promptly closed")
			}
			select {
			case <-closed:
			case <-time.After(time.Second):
				t.Fatal("upstream socket survived revocation")
			}
		})
	}
}
