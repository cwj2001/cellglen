package egressbroker

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const rpcTestSecret = "Bearer private-test-token"

var (
	rpcTestRequest = CredentialRequest{SandboxID: "slot-42", Route: "repo", Host: "git.example", Method: "PATCH"}
	rpcTestExpiry  = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	rpcTestReply   = `{"headerName":"Authorization","headerValue":"` + rpcTestSecret + `","expiresAt":"` + rpcTestExpiry.Format(time.RFC3339) + `"}`
)

func rpcTestSocket(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	// Keep sun_path well under Linux's 108-byte AF_UNIX limit even when TMPDIR
	// and subtest names are long (e.g. CI reflink temp directories).
	dir, err := os.MkdirTemp("/tmp", "cg-rpc-")
	if err != nil {
		dir = t.TempDir()
	} else {
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
	}
	path := filepath.Join(dir, "r.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- http.Serve(ln, handler) }()
	t.Cleanup(func() {
		ln.Close()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Errorf("serve: %v", err)
		}
	})
	return path
}

func rpcTestProvider(t *testing.T, cfg RemoteCredentialProviderConfig) *RemoteCredentialProvider {
	t.Helper()
	p, err := NewRemoteCredentialProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	return p
}

func checkRPCSuccess(t *testing.T, p CredentialProvider, req CredentialRequest) {
	t.Helper()
	c, err := p.Resolve(t.Context(), req)
	defer clear(c.HeaderValue)
	if err != nil || c.HeaderName != "Authorization" || string(c.HeaderValue) != rpcTestSecret || !c.ExpiresAt.Equal(rpcTestExpiry) {
		t.Fatalf("incorrect credential or resolution failure (%T)", err)
	}
}

func checkRPCError(t *testing.T, err, want error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %v", want)
	}
	if strings.Contains(err.Error(), rpcTestSecret) || strings.Contains(err.Error(), "private-response-body") {
		t.Fatal("provider error disclosed secret or response text")
	}
	if err != want {
		t.Fatalf("got error of type %T, want sentinel %v", err, want)
	}
}

func TestRemoteCredentialProviderUnix(t *testing.T) {
	var calls atomic.Int32
	path := rpcTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "POST" || r.Host != "unix" || r.RequestURI != "/v1/credentials/resolve" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("incorrect RPC request target or content type")
		}
		want := map[string]string{"sandboxID": "slot-42", "route": "repo", "host": "git.example", "method": "PATCH"}
		var got map[string]string
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil || !maps.Equal(got, want) {
			t.Error("incorrect RPC JSON fields")
		}
		io.WriteString(w, rpcTestReply)
	})
	p := rpcTestProvider(t, RemoteCredentialProviderConfig{SocketPath: path})
	checkRPCSuccess(t, p, rpcTestRequest)
	checkRPCSuccess(t, p, rpcTestRequest) // Clearing the first result must not affect the cache.
	if calls.Load() != 1 {
		t.Errorf("got %d RPCs, want 1", calls.Load())
	}
}

func rpcTestCertificate(t *testing.T, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(int64(usage)),
		Subject:      pkix.Name{CommonName: "RPC peer"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func TestRemoteCredentialProviderMTLS(t *testing.T) {
	clientCert := rpcTestCertificate(t, x509.ExtKeyUsageClientAuth)
	clients := x509.NewCertPool()
	clients.AddCert(clientCert.Leaf)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.RequestURI != "/base/v1/credentials/resolve" {
			t.Error("wrong method or base URL path")
		}
		if r.TLS == nil || r.TLS.Version < tls.VersionTLS12 || len(r.TLS.VerifiedChains) == 0 || !r.TLS.VerifiedChains[0][0].Equal(clientCert.Leaf) {
			t.Error("missing verified client identity")
		}
		io.WriteString(w, rpcTestReply)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{rpcTestCertificate(t, x509.ExtKeyUsageServerAuth)},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clients,
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	tc := &tls.Config{Certificates: []tls.Certificate{clientCert}, RootCAs: roots}
	p := rpcTestProvider(t, RemoteCredentialProviderConfig{Endpoint: srv.URL + "/base/", TLSConfig: tc})
	checkRPCSuccess(t, p, rpcTestRequest)
	if tc.MinVersion != 0 {
		t.Error("provider modified the caller's TLS configuration")
	}

	dir := t.TempDir()
	raw := fmt.Sprintf(`{"credentialProvider":{"endpoint":%q,"certFile":%q,"keyFile":%q,"caFile":%q,
		"timeoutSeconds":3,"refreshMarginSeconds":7}}`, srv.URL+"/base/", dir+"/client.pem", dir+"/client.key", dir+"/ca.pem")
	var cfg Config
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	norm, err := NormalizeConfig(cfg)
	if err != nil {
		t.Fatalf("offline validation required files: %v", err)
	}
	if err := ValidateConfigFiles(norm); err == nil || strings.Contains(err.Error(), dir) {
		t.Fatal("missing provider files were accepted or disclosed")
	}
	key, err := x509.MarshalPKCS8PrivateKey(clientCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for path, block := range map[string]pem.Block{
		cfg.CredentialProvider.CertFile: {Type: "CERTIFICATE", Bytes: clientCert.Leaf.Raw},
		cfg.CredentialProvider.KeyFile:  {Type: "PRIVATE KEY", Bytes: key},
		cfg.CredentialProvider.CAFile:   {Type: "CERTIFICATE", Bytes: srv.Certificate().Raw},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(&block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := ValidateConfigFiles(norm); err != nil {
		t.Fatal(err)
	}
	b, err := NewBroker(norm, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	checkRPCSuccess(t, b.provider, rpcTestRequest)
	if b.ownedProvider.timeout != 3*time.Second || b.ownedProvider.refreshMargin != 7*time.Second {
		t.Fatal("provider timing fields were not interpreted as seconds")
	}

	cfg.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	blocked, err := NewBroker(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Close()
	_, err = blocked.provider.Resolve(t.Context(), rpcTestRequest)
	checkRPCError(t, err, ErrCredentialProviderUnavailable)
}

func TestProviderConfigDurationJSON(t *testing.T) {
	decode := func(fields string) (Config, error) {
		t.Helper()
		var cfg Config
		raw := `{"credentialProvider":{"socketPath":"/provider.sock",` + fields + `}}`
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.DisallowUnknownFields()
		err := dec.Decode(&cfg)
		return cfg, err
	}
	cfg, err := decode(`"timeout":"750ms","refreshMargin":"1m30s","maxCacheEntries":8`)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var roundTrip Config
	if err := json.Unmarshal(wire, &roundTrip); err != nil {
		t.Fatal(err)
	}
	for _, config := range []Config{cfg, roundTrip} {
		p, err := NewRemoteCredentialProvider(*config.CredentialProvider)
		if err != nil {
			t.Fatal(err)
		}
		if p.timeout != 750*time.Millisecond || p.refreshMargin != 90*time.Second || p.maxCacheEntries != 8 {
			t.Errorf("provider timing or cache limit changed: %v, %v, %d", p.timeout, p.refreshMargin, p.maxCacheEntries)
		}
		p.Close()
	}
	for _, fields := range []string{
		`"timeout":"2562048h"`, `"timeout":9223372036854775808`, `"timeout":null`,
		`"timeout":"1s","timeout":5000000000`, `"timeout":"1s","unknown":true`, `"tlsConfig":{}`,
	} {
		if _, err := decode(fields); err == nil {
			t.Errorf("accepted invalid provider JSON: %s", fields)
		}
	}
	for _, fields := range []string{
		`"timeout":"-1s"`, `"timeout":"30s1ns"`, `"refreshMargin":"-1ns"`,
		`"timeout":"1s","timeoutSeconds":1`, `"refreshMargin":"1s","refreshMarginSeconds":1`,
	} {
		cfg, err := decode(fields)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NormalizeConfig(cfg); !errors.Is(err, ErrCredentialProviderConfigInvalid) {
			t.Errorf("provider accepted invalid limits %s: %v", fields, err)
		}
	}
}

func TestProviderFileConfigValidation(t *testing.T) {
	for _, p := range []RemoteCredentialProviderConfig{
		{SocketPath: "/rpc", CertFile: "/client.pem"},
		{Endpoint: "https://provider.test", CertFile: "/client.pem", CAFile: "/ca.pem"},
		{Endpoint: "https://provider.test", CertFile: "relative", KeyFile: "/key", CAFile: "/ca"},
		{Endpoint: "https://provider.test", CertFile: "/cert", KeyFile: "/a/../key", CAFile: "/ca"},
		{Endpoint: "https://provider.test", CertFile: "/cert", KeyFile: "/key", CAFile: "/ca\n"},
		{SocketPath: "/rpc", TimeoutSeconds: 31},
		{SocketPath: "/rpc", RefreshMarginSeconds: -1},
	} {
		if _, err := NormalizeConfig(Config{CredentialProvider: &p}); !errors.Is(err, ErrCredentialProviderConfigInvalid) {
			t.Fatalf("invalid provider configuration: %v", err)
		}
	}
}

func TestRemoteCredentialProviderInvalidConfig(t *testing.T) {
	const endpoint = "https://provider.example"
	tc := &tls.Config{Certificates: []tls.Certificate{rpcTestCertificate(t, x509.ExtKeyUsageClientAuth)}}
	insecure, oldTLS := tc.Clone(), tc.Clone()
	insecure.InsecureSkipVerify = true
	oldTLS.MinVersion = tls.VersionTLS11
	for i, cfg := range []RemoteCredentialProviderConfig{
		{}, {SocketPath: "/rpc", Endpoint: endpoint, TLSConfig: tc}, {SocketPath: "relative"},
		{SocketPath: "/rpc", Timeout: -1}, {SocketPath: "/rpc", Timeout: 31 * time.Second},
		{SocketPath: "/rpc", RefreshMargin: -1}, {SocketPath: "/rpc", MaxCacheEntries: -1},
		{Endpoint: endpoint}, {Endpoint: endpoint, TLSConfig: &tls.Config{}},
		{Endpoint: endpoint, TLSConfig: insecure}, {Endpoint: endpoint, TLSConfig: oldTLS},
		{Endpoint: "http://provider.example", TLSConfig: tc}, {Endpoint: "https:///path", TLSConfig: tc},
		{Endpoint: "https://user:password@provider.example", TLSConfig: tc},
		{Endpoint: endpoint + "?q=1", TLSConfig: tc}, {Endpoint: endpoint + "#frag", TLSConfig: tc},
		{Endpoint: endpoint + "?", TLSConfig: tc}, {Endpoint: endpoint + "#", TLSConfig: tc},
	} {
		p, err := NewRemoteCredentialProvider(cfg)
		if p != nil {
			p.Close()
			t.Fatalf("accepted invalid config %d", i)
		}
		checkRPCError(t, err, ErrCredentialProviderConfigInvalid)
	}
}

func TestRemoteCredentialProviderInvalidRequest(t *testing.T) {
	p := rpcTestProvider(t, RemoteCredentialProviderConfig{SocketPath: "/unused"})
	for i := range 4 {
		for _, bad := range []string{"", "bad\x00field", "bad\r\nfield", "bad\x7f", "\xff"} {
			req := rpcTestRequest
			fields := [...]*string{&req.SandboxID, &req.Route, &req.Host, &req.Method}
			*fields[i] = bad
			_, err := p.Resolve(t.Context(), req)
			checkRPCError(t, err, ErrCredentialRequestInvalid)
		}
	}
}

func checkRPCWiped(t *testing.T, value []byte) {
	t.Helper()
	if len(value) == 0 {
		t.Fatal("no cache entry to inspect")
	}
	for _, b := range value {
		if b != 0 {
			t.Fatal("cache entry was not wiped")
		}
	}
}

func TestRemoteCredentialProviderRefresh(t *testing.T) {
	var calls atomic.Int32
	path := rpcTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.WriteString(w, rpcTestReply)
	})
	now := rpcTestExpiry.Add(-time.Minute)
	p := rpcTestProvider(t, RemoteCredentialProviderConfig{
		SocketPath: path, RefreshMargin: 10 * time.Second, Now: func() time.Time { return now },
	})
	checkRPCSuccess(t, p, rpcTestRequest)
	old := p.cache[rpcTestRequest].HeaderValue
	now = rpcTestExpiry.Add(-10*time.Second - time.Nanosecond)
	checkRPCSuccess(t, p, rpcTestRequest)
	if calls.Load() != 1 {
		t.Fatal("refreshed before the margin")
	}
	now = now.Add(time.Nanosecond)
	checkRPCSuccess(t, p, rpcTestRequest)
	checkRPCWiped(t, old)
	checkRPCSuccess(t, p, rpcTestRequest)
	if calls.Load() != 3 {
		t.Fatal("reused a credential at or inside its refresh margin")
	}
}

func TestRemoteCredentialProviderEvictionAndClose(t *testing.T) {
	var calls atomic.Int32
	path := rpcTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.WriteString(w, rpcTestReply)
	})
	p := rpcTestProvider(t, RemoteCredentialProviderConfig{SocketPath: path, MaxCacheEntries: 1})
	checkRPCSuccess(t, p, rpcTestRequest)
	for i := range 4 {
		old := p.cache[rpcTestRequest].HeaderValue
		req := rpcTestRequest
		fields := [...]*string{&req.SandboxID, &req.Route, &req.Host, &req.Method}
		*fields[i] += "X"
		checkRPCSuccess(t, p, req)
		checkRPCWiped(t, old)
		checkRPCSuccess(t, p, rpcTestRequest)
	}
	if calls.Load() != 9 || len(p.cache) != 1 {
		t.Fatal("cache did not isolate the full request tuple or enforce its bound")
	}
	cached := p.cache[rpcTestRequest].HeaderValue
	if string(cached) != rpcTestSecret {
		t.Fatal("missing cached value before close")
	}
	for range 2 {
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		checkRPCWiped(t, cached)
		_, err := p.Resolve(t.Context(), rpcTestRequest)
		checkRPCError(t, err, ErrCredentialProviderClosed)
	}
}

type rpcTestTransport func(*http.Request) (*http.Response, error)

func (f rpcTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRemoteCredentialProviderSingleflight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		gate := make(chan struct{})
		p := rpcTestProvider(t, RemoteCredentialProviderConfig{
			SocketPath: "/unused",
			transport: rpcTestTransport(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				<-gate
				w := httptest.NewRecorder()
				io.WriteString(w, rpcTestReply)
				return w.Result(), nil
			}),
		})
		var results [16]Credential
		var errs [16]error
		var wg sync.WaitGroup
		for i := range results {
			wg.Go(func() { results[i], errs[i] = p.Resolve(t.Context(), rpcTestRequest) })
		}
		synctest.Wait() // All callers are now blocked, before any response can enter the cache.
		close(gate)
		wg.Wait()
		if calls.Load() != 1 {
			t.Errorf("got %d concurrent RPCs, want 1", calls.Load())
		}
		for i, c := range results {
			if errs[i] != nil || string(c.HeaderValue) != rpcTestSecret {
				t.Errorf("caller %d did not receive a private value", i)
			}
			clear(c.HeaderValue)
		}
		checkRPCSuccess(t, p, rpcTestRequest)
	})
}

func TestRemoteCredentialProviderSeparatesConcurrentRouteIdentities(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		var calls atomic.Int32
		p := rpcTestProvider(t, RemoteCredentialProviderConfig{
			SocketPath: "/unused",
			transport: rpcTestTransport(func(r *http.Request) (*http.Response, error) {
				defer r.Body.Close()
				var q CredentialRequest
				if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
					return nil, err
				}
				calls.Add(1)
				<-gate
				w := httptest.NewRecorder()
				fmt.Fprintf(w, `{"headerName":"Authorization","headerValue":"%s-%d","expiresAt":"%s"}`,
					q.RouteName, q.Port, rpcTestExpiry.Format(time.RFC3339))
				return w.Result(), nil
			}),
		})
		one := rpcTestRequest
		one.RouteName, one.Port = "one", 443
		two, three := one, one
		two.RouteName = "two"
		three.Port = 8443
		var wg sync.WaitGroup
		for _, tc := range []struct {
			request CredentialRequest
			want    string
		}{{one, "one-443"}, {two, "two-443"}, {three, "one-8443"}} {
			wg.Go(func() {
				c, err := p.Resolve(t.Context(), tc.request)
				defer clear(c.HeaderValue)
				if err != nil || string(c.HeaderValue) != tc.want {
					t.Errorf("credential crossing for route %s on port %d: %v", tc.request.RouteName, tc.request.Port, err)
				}
			})
		}
		synctest.Wait()
		close(gate)
		wg.Wait()
		if calls.Load() != 3 {
			t.Errorf("different named origins shared an RPC: %d", calls.Load())
		}
	})
}

func TestRemoteCredentialProviderResponses(t *testing.T) {
	const limit = 16 << 10
	atLimit := rpcTestReply + strings.Repeat(" ", limit-len(rpcTestReply))
	invalid := ErrCredentialProviderResponseInvalid
	unavailable := ErrCredentialProviderUnavailable
	for _, tt := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"redirect", 307, rpcTestReply, unavailable},
		{"non-200", 403, "private-response-body: " + rpcTestSecret, unavailable},
		{"at-limit", 200, atLimit, nil},
		{"over-limit", 200, atLimit + " ", invalid},
		{"invalid-json", 200, rpcTestReply + "{", invalid},
		{"bad-name", 200, strings.Replace(rpcTestReply, "Authorization", "Bad Header", 1), invalid},
		{"forbidden-name", 200, strings.Replace(rpcTestReply, "Authorization", "Host", 1), invalid},
		{"empty", 200, strings.Replace(rpcTestReply, rpcTestSecret, "", 1), invalid},
		{"crlf", 200, strings.Replace(rpcTestReply, rpcTestSecret, rpcTestSecret+`\r\nInjected: yes`, 1), invalid},
		{"del", 200, strings.Replace(rpcTestReply, rpcTestSecret, rpcTestSecret+`\u007f`, 1), invalid},
		{"bad-expiry", 200, strings.Replace(rpcTestReply, rpcTestExpiry.Format(time.RFC3339), "tomorrow", 1), invalid},
		{"expired", 200, strings.Replace(rpcTestReply, "2099", "2000", 1), invalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			path := rpcTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == "/other" {
					t.Error("provider followed redirect")
					return
				}
				if tt.status == 307 {
					w.Header().Set("Location", "/other")
				}
				w.WriteHeader(tt.status)
				io.WriteString(w, tt.body)
			})
			p := rpcTestProvider(t, RemoteCredentialProviderConfig{SocketPath: path})
			if tt.want == nil {
				checkRPCSuccess(t, p, rpcTestRequest)
				return
			}
			for range 2 {
				_, err := p.Resolve(t.Context(), rpcTestRequest)
				checkRPCError(t, err, tt.want)
			}
			if calls.Load() != 2 {
				t.Error("unexpected RPC count on repeated failure")
			}
		})
	}
}

func TestRemoteCredentialProviderTimeout(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	started := make(chan struct{})
	path := rpcTestSocket(t, func(http.ResponseWriter, *http.Request) {
		close(started)
		<-release
	})
	p := rpcTestProvider(t, RemoteCredentialProviderConfig{SocketPath: path, Timeout: 200 * time.Millisecond})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, err := p.Resolve(ctx, rpcTestRequest)
	checkRPCError(t, err, ErrCredentialProviderUnavailable)
	if ctx.Err() != nil {
		t.Fatal("provider did not enforce its own timeout")
	}
	select {
	case <-started:
	default:
		t.Fatal("request did not reach the blocking server")
	}
}
