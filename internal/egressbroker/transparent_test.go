package egressbroker

import (
	"bufio"
	"bytes"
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
	"io"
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
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func writeSecretFile(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

// startDomainTLSUpstream starts an HTTPS server presenting a leaf cert signed
// by a fresh test CA for the given DNS hostnames, writing the CA PEM file to
// dir with mode 0644 and returning (server, port, caFilePath).
func startDomainTLSUpstream(t *testing.T, dir, caName string, hosts []string, handler http.Handler) (*httptest.Server, uint16, string) {
	t.Helper()
	return startProtocolUpstream(t, dir, caName, hosts, handler, false)
}

func startProtocolUpstream(t *testing.T, dir, caName string, hosts []string, handler http.Handler, h2 bool) (*httptest.Server, uint16, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Upstream Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(dir, caName)
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: hosts[0]},
		DNSNames:     hosts,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = h2
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER},
			PrivateKey:  leafKey,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().(*net.TCPAddr)
	return srv, uint16(addr.Port), caFile
}

// newGuestTLSClient builds an HTTP/1.1 client that connects all TLS traffic to
// brokerAddr (simulating netns DNAT from 172.30.0.1:<port> -> <host>:18080)
// while verifying the server certificate strictly against the sandbox's
// ephemeral CA and sending the real hostname in TLS SNI + HTTP Host header.
func newGuestTLSClient(t *testing.T, brokerAddr netip.AddrPort, caPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed parsing sandbox ephemeral CA PEM")
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", brokerAddr.String())
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func TestConfigValidationAndHelpers(t *testing.T) {
	dir := t.TempDir()
	sec := writeSecretFile(t, dir, "openai.key", "sk-real-test-secret\n", 0o600)

	valid := Config{
		Routes: []CredentialRouteConfig{{
			Name:         "openai",
			Origin:       "https://API.OpenAI.com",
			HeaderName:   "Authorization",
			HeaderPrefix: "Bearer ",
			SecretFile:   sec,
			EnvVar:       "OPENAI_API_KEY",
		}},
	}
	norm, err := NormalizeConfig(valid)
	if err != nil {
		t.Fatalf("NormalizeConfig failed: %v", err)
	}
	if norm.Routes[0].Origin != "https://api.openai.com" {
		t.Fatalf("unexpected canonical origin: %q", norm.Routes[0].Origin)
	}

	// Reject raw IP literal origin (TLS SNI requires DNS hostname).
	badIP := valid
	badIP.Routes = []CredentialRouteConfig{{
		Name:       "iproute",
		Origin:     "https://127.0.0.1:8443",
		HeaderName: "Authorization",
		SecretFile: sec,
	}}
	if err := ValidateConfigFields(badIP); err == nil {
		t.Fatal("accepted raw IP literal origin")
	}

	// Reject port 53 origin (conflicts with slot DNS proxy).
	badPort53 := valid
	badPort53.Routes = []CredentialRouteConfig{{
		Name:       "dnsport",
		Origin:     "https://api.openai.com:53",
		HeaderName: "Authorization",
		SecretFile: sec,
	}}
	if err := ValidateConfigFields(badPort53); err == nil {
		t.Fatal("accepted port 53 origin")
	}

	// Reject duplicate (originHost, originPort) across routes.
	dupOrigin := Config{
		Routes: []CredentialRouteConfig{
			{Name: "openai-a", Origin: "https://api.openai.com", HeaderName: "Authorization", SecretFile: sec},
			{Name: "openai-b", Origin: "https://API.OPENAI.COM:443", HeaderName: "x-api-key", SecretFile: sec},
		},
	}
	if err := ValidateConfigFields(dupOrigin); err == nil {
		t.Fatal("accepted duplicate (host, port) across two routes")
	}

	// Allow same host on two DIFFERENT ports (443 vs 19443).
	multiPort := Config{
		Routes: []CredentialRouteConfig{
			{Name: "llm-main", Origin: "https://llm.internal.test", HeaderName: "Authorization", HeaderPrefix: "Bearer ", SecretFile: sec, EnvVar: "LLM_MAIN_KEY"},
			{Name: "llm-alt", Origin: "https://llm.internal.test:19443", HeaderName: "x-api-key", SecretFile: sec, EnvVar: "LLM_ALT_KEY"},
		},
	}
	if err := ValidateConfigFields(multiPort); err != nil {
		t.Fatalf("rejected distinct ports on same host: %v", err)
	}

	// Reject invalid/reserved EnvVar names.
	for _, badEnv := range []string{"1BAD", "BAD-VAR", "SSL_CERT_FILE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "PATH", "E2B_SANDBOX"} {
		badCfg := valid
		badCfg.Routes = []CredentialRouteConfig{{
			Name:       "openai",
			Origin:     "https://api.openai.com",
			HeaderName: "Authorization",
			SecretFile: sec,
			EnvVar:     badEnv,
		}}
		if err := ValidateConfigFields(badCfg); err == nil {
			t.Fatalf("accepted invalid/reserved envVar %q", badEnv)
		}
	}

	// Reject duplicate static RequirePlaceholder across routes.
	dupPH := Config{
		Routes: []CredentialRouteConfig{
			{Name: "a", Origin: "https://a.example.com", HeaderName: "Authorization", SecretFile: sec, RequirePlaceholder: "same-ph"},
			{Name: "b", Origin: "https://b.example.com", HeaderName: "Authorization", SecretFile: sec, RequirePlaceholder: "same-ph"},
		},
	}
	if err := ValidateConfigFields(dupPH); err == nil {
		t.Fatal("accepted duplicate static requirePlaceholder across routes")
	}

	// Reject metadata CIDR in AllowedPrivateCIDRs.
	metaCIDR := valid
	metaCIDR.Routes = []CredentialRouteConfig{{
		Name:                 "meta",
		Origin:               "https://meta.internal.test",
		HeaderName:           "Authorization",
		SecretFile:           sec,
		AllowPrivateUpstream: true,
		AllowedPrivateCIDRs:  []netip.Prefix{netip.MustParsePrefix("169.254.0.0/16")},
	}}
	if err := ValidateConfigFields(metaCIDR); err == nil {
		t.Fatal("accepted cloud metadata overlap in allowedPrivateCIDRs")
	}

	// Verify PortsForRoutes, SyntheticHostsForRoutes, and GenerateSandboxPlaceholders.
	b, err := NewBroker(multiPort, Options{})
	if err != nil {
		t.Fatalf("NewBroker failed: %v", err)
	}
	defer b.Close()
	ports, err := b.PortsForRoutes([]string{"llm-alt", "llm-main"})
	if err != nil || len(ports) != 2 || ports[0] != 443 || ports[1] != 19443 {
		t.Fatalf("unexpected PortsForRoutes: %v err=%v", ports, err)
	}
	syn, err := b.SyntheticHostsForRoutes([]string{"llm-main"}, netip.MustParseAddr("172.30.0.1"))
	if err != nil || syn["llm.internal.test"] != netip.MustParseAddr("172.30.0.1") {
		t.Fatalf("unexpected SyntheticHostsForRoutes: %v err=%v", syn, err)
	}
	phs, envs, err := b.GenerateSandboxPlaceholders([]string{"llm-main", "llm-alt"})
	if err != nil {
		t.Fatalf("GenerateSandboxPlaceholders failed: %v", err)
	}
	if !strings.HasPrefix(phs["llm-main"], PlaceholderPrefix) || len(phs["llm-main"]) != len(PlaceholderPrefix)+24 {
		t.Fatalf("unexpected generated placeholder format: %q", phs["llm-main"])
	}
	if envs["LLM_MAIN_KEY"] != phs["llm-main"] || envs["LLM_ALT_KEY"] != phs["llm-alt"] || phs["llm-main"] == phs["llm-alt"] {
		t.Fatalf("unexpected placeholder/envVars mapping: phs=%v envs=%v", phs, envs)
	}
}

func TestSecretAndCAFileHardening(t *testing.T) {
	dir := t.TempDir()
	// Mode 0644 secret must be rejected.
	badMode := writeSecretFile(t, dir, "world.key", "sk-secret", 0o644)
	if _, err := readSecretFile(badMode); !errors.Is(err, ErrSecretPermissions) {
		t.Fatalf("expected ErrSecretPermissions for 0644, got %v", err)
	}
	// Symlink secret must be rejected.
	good := writeSecretFile(t, dir, "good.key", "sk-secret\r\n", 0o600)
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(link); !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("expected ErrSecretUnavailable for symlink, got %v", err)
	}
	// Control character in secret rejected.
	ctrl := writeSecretFile(t, dir, "ctrl.key", "sk-bad\r\nX-Injected: 1", 0o600)
	if _, err := readSecretFile(ctrl); !errors.Is(err, ErrSecretInvalid) {
		t.Fatalf("expected ErrSecretInvalid for CRLF injection, got %v", err)
	}
	// Valid secret trims trailing CRLF.
	got, err := readSecretFile(good)
	if err != nil || string(got) != "sk-secret" {
		t.Fatalf("readSecretFile failed: got=%q err=%v", string(got), err)
	}
	clear(got)
}

func TestSSRFAndProtectedPrefixesBlocking(t *testing.T) {
	hardDeny := []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}
	allowLoopback := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}

	for _, blocked := range []string{
		"169.254.169.254",
		"169.254.170.2",
		"169.254.0.2",
		"100.64.1.2",
		"fe80::1234",
		"127.1.2.3",
		"::1",
		"::ffff:198.51.100.10",
		"ff02::1",
		"224.0.0.1",
		"fd00:ec2::254",
		"172.30.0.1",
		"10.200.0.2",
		"198.51.100.10",
		"10.0.0.5",
		"192.168.1.1",
	} {
		ip := netip.MustParseAddr(blocked)
		allowed := []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}
		if ip == netip.MustParseAddr("10.0.0.5") || ip == netip.MustParseAddr("192.168.1.1") {
			allowed = allowLoopback // Other private addresses are still default-deny.
		}
		if err := ValidateDestinationIP(ip, hardDeny, nil, true, allowed); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected ErrSSRFBlocked for %s, got %v", blocked, err)
		}
	}
	if err := ValidateDestinationIP(netip.MustParseAddr("127.0.0.1"), hardDeny, nil, false, nil); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("loopback must be blocked when allowPrivateUpstream=false, got %v", err)
	}
	if err := ValidateDestinationIP(netip.MustParseAddr("127.0.0.1"), hardDeny, nil, true, allowLoopback); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("loopback override bypassed the hard floor: %v", err)
	}
	// Split-answer DNS rebinding: one public IP + one metadata IP must fail closed!
	dialer := newRouteDialer("api.example.com", "443", nil, nil, false, nil, IPResolverFunc(func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("169.254.169.254")}, nil
	}), time.Second, dialDependencies{})
	if _, err := dialer(context.Background(), "tcp", "api.example.com:443"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("split-answer DNS rebinding not blocked: %v", err)
	}
}

func TestBrokerHardProtectionAppliesToStaticAndDynamicDials(t *testing.T) {
	private := netip.MustParseAddr("fd20:9999::20")
	routedSlot := netip.MustParseAddr("2001:db8:1200:2::2")
	ulaSlot := netip.MustParseAddr("fd20:1200:0:2::2")
	ulaGateway := netip.MustParseAddr("fd20:1200:0:1::1")
	allowed := []netip.Prefix{netip.MustParsePrefix("fd20::/16")}
	var resolved []netip.Addr
	b, err := NewBroker(Config{
		Routes: []CredentialRouteConfig{{
			Name:                 "api",
			Origin:               "https://api.example.test",
			HeaderName:           "Authorization",
			SecretFile:           writeSecretFile(t, t.TempDir(), "api.secret", "test-upstream-credential", 0o600),
			AllowPrivateUpstream: true,
			AllowedPrivateCIDRs:  allowed,
		}},
		DynamicAllowedPrivateCIDRs: allowed,
	}, Options{
		HardProtected: []netip.Prefix{
			netip.MustParsePrefix("2001:db8:1200::/48"),
			netip.MustParsePrefix("fd20:1200::/48"),
		},
		Resolver: IPResolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
			return resolved, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)

	// Both dialers validate the entire DNS answer before dialing. A canceled
	// context prevents any socket connection even on an unexpected allow.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, transport := range []struct {
		name string
		tr   *http.Transport
	}{
		{"static", b.table.Load().routes["api"].transport},
		{"dynamic", b.dynamicClientFor(AuthGrant{SandboxID: "test"}).httpClient.Transport.(*http.Transport)},
	} {
		t.Run(transport.name, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				ips  []netip.Addr
				want error
			}{
				{"routed sibling", []netip.Addr{routedSlot}, ErrSSRFBlocked},
				{"ULA sibling with private exception", []netip.Addr{ulaSlot}, ErrSSRFBlocked},
				{"ULA gateway with private exception", []netip.Addr{ulaGateway}, ErrSSRFBlocked},
				{"mixed DNS answers", []netip.Addr{private, ulaGateway}, ErrSSRFBlocked},
				{"allowed private upstream", []netip.Addr{private}, context.Canceled},
			} {
				t.Run(tc.name, func(t *testing.T) {
					resolved = tc.ips
					conn, err := transport.tr.DialContext(ctx, "tcp", "api.example.test:443")
					if conn != nil {
						conn.Close()
					}
					if !errors.Is(err, tc.want) {
						t.Fatalf("expected %v, got %v", tc.want, err)
					}
				})
			}
		})
	}
}

const fixtureUpstreamIP = "10.42.130.20"

func fixtureUpstreamDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host != fixtureUpstreamIP {
		return nil, errors.New("unexpected address in test TCP connector")
	}
	return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
}

func TestTransparentSelectiveSNITLSBrokerEndToEnd(t *testing.T) {
	dir := t.TempDir()
	const (
		realOpenAISecret = "example-openai-fixture-alpha"
		realGitHubSecret = "example-github-fixture-beta"
		realDirectSecret = "direct-secret-value-5555"
		staticGitHubPH   = "gh_static_placeholder_1234"
	)
	openaiSecFile := writeSecretFile(t, dir, "openai.secret", realOpenAISecret+"\n", 0o600)
	githubSecFile := writeSecretFile(t, dir, "github.secret", realGitHubSecret+"\n", 0o600)
	directSecFile := writeSecretFile(t, dir, "direct.secret", realDirectSecret+"\n", 0o600)

	var (
		mu              sync.Mutex
		upstreamHeaders []http.Header
		redirectHit     atomic.Int32
		streamStarted   = make(chan struct{})
		streamRelease   = make(chan struct{})
	)
	_, openaiPort, openaiCA := startDomainTLSUpstream(t, dir, "openai-ca.pem", []string{"api.openai.test"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamHeaders = append(upstreamHeaders, r.Header.Clone())
		mu.Unlock()
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"auth":"verified"}`))
		case "/v1/redirect":
			redirectHit.Add(1)
			http.Redirect(w, r, "https://evil.attacker.test/steal", http.StatusFound)
		case "/v1/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: chunk1\n\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			close(streamStarted)
			select {
			case <-streamRelease:
			case <-r.Context().Done():
			}
		case "/v1/stream-expiring":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: chunk1\n\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	_, githubPort, githubCA := startDomainTLSUpstream(t, dir, "github-ca.pem", []string{"api.github.test"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token "+realGitHubSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"user":"cellglen-bot"}`))
	}))

	_, directPort, directCA := startDomainTLSUpstream(t, dir, "direct-ca.pem", []string{"direct.api.test"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != realDirectSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"direct":true}`))
	}))

	// Route pointing to forbidden metadata IP to verify SSRF refusal through full TLS path.
	_, _, metaCA := startDomainTLSUpstream(t, dir, "meta-ca.pem", []string{"meta.ssrf.test"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	var (
		auditMu     sync.Mutex
		auditEvents []AuditEvent
	)
	recordAudit := func(ev AuditEvent) {
		auditMu.Lock()
		auditEvents = append(auditEvents, ev)
		auditMu.Unlock()
	}
	getAuditEvents := func(sandboxID string) []AuditEvent {
		auditMu.Lock()
		defer auditMu.Unlock()
		var out []AuditEvent
		for _, ev := range auditEvents {
			if ev.SandboxID == sandboxID {
				out = append(out, ev)
			}
		}
		return out
	}
	cfg := Config{
		MaxInFlightPerSlot:     4,
		MaxRequestBodyBytes:    1024,
		UpstreamTimeoutSeconds: 10,
		Routes: []CredentialRouteConfig{
			{
				Name:                 "openai",
				Origin:               "https://api.openai.test:" + itoaPort(openaiPort),
				HeaderName:           "Authorization",
				HeaderPrefix:         "Bearer ",
				SecretFile:           openaiSecFile,
				EnvVar:               "OPENAI_API_KEY",
				AllowedMethods:       []string{"GET", "POST"},
				AllowedPathPrefixes:  []string{"/v1/"},
				CAFile:               openaiCA,
				AllowPrivateUpstream: true,
				AllowedPrivateCIDRs:  []netip.Prefix{netip.MustParsePrefix(fixtureUpstreamIP + "/32")},
			},
			{
				Name:                 "github",
				Origin:               "https://api.github.test:" + itoaPort(githubPort),
				HeaderName:           "Authorization",
				HeaderPrefix:         "token ",
				SecretFile:           githubSecFile,
				EnvVar:               "GITHUB_TOKEN",
				RequirePlaceholder:   staticGitHubPH,
				CAFile:               githubCA,
				AllowPrivateUpstream: true,
				AllowedPrivateCIDRs:  []netip.Prefix{netip.MustParsePrefix(fixtureUpstreamIP + "/32")},
			},
			{
				Name:                 "direct",
				Origin:               "https://direct.api.test:" + itoaPort(directPort),
				HeaderName:           "X-Api-Key",
				SecretFile:           directSecFile,
				CAFile:               directCA,
				AllowPrivateUpstream: true,
				AllowedPrivateCIDRs:  []netip.Prefix{netip.MustParsePrefix(fixtureUpstreamIP + "/32")},
			},
			{
				Name:                 "ssrf",
				Origin:               "https://meta.ssrf.test",
				HeaderName:           "Authorization",
				SecretFile:           openaiSecFile,
				CAFile:               metaCA,
				AllowPrivateUpstream: true,
				AllowedPrivateCIDRs:  []netip.Prefix{netip.MustParsePrefix(fixtureUpstreamIP + "/32")},
			},
		},
	}

	broker, err := NewBroker(cfg, Options{
		NodeID:      "node-test",
		AuditSink:   recordAudit,
		DialContext: fixtureUpstreamDial,
		Resolver: IPResolverFunc(func(_ context.Context, _, host string) ([]netip.Addr, error) {
			if host == "meta.ssrf.test" {
				return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
			}
			return []netip.Addr{netip.MustParseAddr(fixtureUpstreamIP)}, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewBroker failed: %v", err)
	}
	defer broker.Close()

	ca, err := GenerateEphemeralCA("sbx-transparent-1")
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()

	grantedRoutes := []string{"openai", "github", "direct", "ssrf"}
	placeholders, envVars, err := broker.GenerateSandboxPlaceholders(grantedRoutes)
	if err != nil {
		t.Fatal(err)
	}
	openaiPH := placeholders["openai"]
	if !strings.HasPrefix(openaiPH, PlaceholderPrefix) || envVars["OPENAI_API_KEY"] != openaiPH || envVars["GITHUB_TOKEN"] != staticGitHubPH {
		t.Fatalf("unexpected generated placeholders/envVars: %v / %v", placeholders, envVars)
	}

	streamCtx, cancelStream := context.WithCancel(context.Background())
	defer cancelStream()

	var authMu sync.Mutex
	curStreamCtx := streamCtx
	curExpiresAt := time.Now().UTC().Add(time.Hour)
	makeGrant := func() AuthGrant {
		authMu.Lock()
		sc := curStreamCtx
		exp := curExpiresAt
		authMu.Unlock()
		return AuthGrant{
			SandboxID:     "sbx-transparent-1",
			Owner:         core.ExecutionOwner{NodeID: "node-test", Incarnation: "inc-1", Generation: 1},
			PolicyDigest:  strings.Repeat("a", 64),
			AllowedRoutes: grantedRoutes,
			Placeholders:  placeholders,
			CA:            ca,
			ExpiresAt:     exp,
			StreamCtx:     sc,
		}
	}

	ln, err := ListenSlot(SlotBrokerListenerConfig{
		ListenAddr:  netip.MustParseAddrPort("127.0.0.1:0"),
		PinnedPeer:  netip.MustParseAddr("127.0.0.1"),
		TLSConfig:   broker.TLSConfigForSlot(func(context.Context) (AuthGrant, error) { return makeGrant(), nil }),
		Handler:     broker.HandlerForSlot(func(context.Context) (AuthGrant, error) { return makeGrant(), nil }),
		MaxInFlight: 4,
	})
	if err != nil {
		t.Fatalf("ListenSlot failed: %v", err)
	}
	defer ln.Close()

	client := newGuestTLSClient(t, ln.Addr(), ca.CertPEM())

	// 1. Valid transparent request with auto-generated cg_ph_... placeholder swap.
	req, _ := http.NewRequest(http.MethodGet, "https://api.openai.test:"+itoaPort(openaiPort)+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+openaiPH)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("valid transparent request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("unexpected openai response: status=%d body=%s", resp.StatusCode, body)
	}
	mu.Lock()
	if len(upstreamHeaders) != 1 || upstreamHeaders[0].Get("Authorization") != "Bearer "+realOpenAISecret {
		t.Fatalf("upstream did not receive swapped real secret: %+v", upstreamHeaders)
	}
	mu.Unlock()

	// 2. Valid static placeholder route (github).
	req, _ = http.NewRequest(http.MethodGet, "https://api.github.test:"+itoaPort(githubPort)+"/user", nil)
	req.Header.Set("Authorization", "token "+staticGitHubPH)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("valid github request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for github route, got %d", resp.StatusCode)
	}

	// 3. Direct injection mode (no EnvVar, no RequirePlaceholder): guest header stripped & real secret injected.
	req, _ = http.NewRequest(http.MethodGet, "https://direct.api.test:"+itoaPort(directPort)+"/items", nil)
	req.Header.Set("X-Api-Key", "untrusted-guest-value")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("valid direct request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for direct route, got %d", resp.StatusCode)
	}

	// 4. Missing/wrong placeholder -> 403 Forbidden.
	req, _ = http.NewRequest(http.MethodGet, "https://api.openai.test:"+itoaPort(openaiPort)+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer wrong-placeholder")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong placeholder, got %d", resp.StatusCode)
	}

	// 5. Cross-route placeholder exfiltration in custom header AND query -> 403 Forbidden!
	req, _ = http.NewRequest(http.MethodGet, "https://api.openai.test:"+itoaPort(openaiPort)+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+openaiPH)
	req.Header.Set("X-Exfil", "leaking-"+staticGitHubPH)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-route header exfiltration, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, "https://api.openai.test:"+itoaPort(openaiPort)+"/v1/models?leak="+staticGitHubPH, nil)
	req.Header.Set("Authorization", "Bearer "+openaiPH)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-route query exfiltration, got %d", resp.StatusCode)
	}

	// 5b. Cross-route placeholder exfiltration with malformed percent-escape (?bad=%ZZ&leak=%67h_...)
	//     AND cross-route placeholder smuggled in an HTTP header NAME -> BOTH 403 Forbidden!
	encodedGH := "%67" + staticGitHubPH[1:] // URL-encode leading 'g' so raw query text does not literally match
	req, _ = http.NewRequest(http.MethodGet, "https://api.openai.test:"+itoaPort(openaiPort)+"/v1/models?bad=%ZZ&leak="+encodedGH, nil)
	req.Header.Set("Authorization", "Bearer "+openaiPH)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for malformed-query + percent-encoded cross-route exfiltration, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, "https://api.openai.test:"+itoaPort(openaiPort)+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+openaiPH)
	req.Header["X-Leak-"+staticGitHubPH] = []string{"1"}
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-route placeholder in header name, got %d", resp.StatusCode)
	}

	// 5c. Malformed raw ClientHello SNI ("api.openai.test..") rejected directly in GetConfigForClient.
	//     (Go's tls.Dial strips trailing dots client-side, so invoke GetConfigForClient directly to simulate a raw client.)
	slotTLS := broker.TLSConfigForSlot(func(context.Context) (AuthGrant, error) { return makeGrant(), nil })
	if _, hsErr := slotTLS.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "api.openai.test.."}); !errors.Is(hsErr, ErrRouteDenied) {
		t.Fatalf("malformed double-dot SNI expected ErrRouteDenied at handshake, got %v", hsErr)
	}

	// 6. Domain fronting (TLS SNI = api.openai.test, HTTP Host = api.github.test) -> 403 Forbidden!
	req, _ = http.NewRequest(http.MethodGet, "https://api.openai.test:"+itoaPort(openaiPort)+"/v1/models", nil)
	req.Host = "api.github.test:" + itoaPort(githubPort)
	req.Header.Set("Authorization", "Bearer "+openaiPH)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for SNI/Host domain fronting, got %d", resp.StatusCode)
	}

	// 7. Port confusion (TLS SNI = api.openai.test, Host port != configured route port) -> 403 Forbidden!
	req, _ = http.NewRequest(http.MethodGet, "https://api.openai.test:"+itoaPort(openaiPort)+"/v1/models", nil)
	req.Host = "api.openai.test:443"
	req.Header.Set("Authorization", "Bearer "+openaiPH)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for port confusion, got %d", resp.StatusCode)
	}

	// 8. Ungranted SNI -> TLS handshake rejected BEFORE HTTP!
	req, _ = http.NewRequest(http.MethodGet, "https://evil.ungranted.test/v1/models", nil)
	if _, err := client.Do(req); err == nil {
		t.Fatal("expected TLS handshake rejection for ungranted SNI")
	}

	// 9. Method & path prefix restrictions + traversal defense.
	req, _ = http.NewRequest(http.MethodDelete, "https://api.openai.test:"+itoaPort(openaiPort)+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+openaiPH)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed DELETE method, got %d", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodGet, "https://api.openai.test:"+itoaPort(openaiPort)+"/admin/keys", nil)
	req.Header.Set("Authorization", "Bearer "+openaiPH)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed path prefix, got %d", resp.StatusCode)
	}

	// 10. 3xx redirect non-follow: guest receives 302 directly, zero secret forwarded to Location.
	req, _ = http.NewRequest(http.MethodGet, "https://api.openai.test:"+itoaPort(openaiPort)+"/v1/redirect", nil)
	req.Header.Set("Authorization", "Bearer "+openaiPH)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "https://evil.attacker.test/steal" || redirectHit.Load() != 1 {
		t.Fatalf("unexpected redirect behavior: status=%d location=%q hits=%d", resp.StatusCode, resp.Header.Get("Location"), redirectHit.Load())
	}

	// 11. Protected metadata SSRF blocked -> 403 Forbidden.
	req, _ = http.NewRequest(http.MethodGet, "https://meta.ssrf.test/latest/meta-data", nil)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for SSRF metadata destination, got %d", resp.StatusCode)
	}

	// 12. Oversized request body -> 413 Request Entity Too Large.
	req, _ = http.NewRequest(http.MethodPost, "https://api.openai.test:"+itoaPort(openaiPort)+"/v1/models", bytes.NewReader(bytes.Repeat([]byte("x"), 2048)))
	req.Header.Set("Authorization", "Bearer "+openaiPH)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", resp.StatusCode)
	}

	// 13. A1 stream cancellation immediately cuts off active SSE stream.
	req, _ = http.NewRequest(http.MethodGet, "https://api.openai.test:"+itoaPort(openaiPort)+"/v1/stream", nil)
	req.Header.Set("Authorization", "Bearer "+openaiPH)
	streamResp, err := client.Do(req)
	if err != nil {
		t.Fatalf("SSE stream request failed: %v", err)
	}
	<-streamStarted
	reader := bufio.NewReader(streamResp.Body)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, "chunk1") {
		t.Fatalf("expected first SSE chunk, got %q err=%v", line, err)
	}
	cancelStream()
	close(streamRelease)
	readDone := make(chan error, 1)
	go func() {
		_, rerr := io.ReadAll(reader)
		readDone <- rerr
	}()
	select {
	case <-readDone:
	case <-time.After(3 * time.Second):
		t.Fatal("active broker SSE stream was not cancelled promptly on A1 revocation")
	}
	streamResp.Body.Close()

	// 13b. Mid-stream lease expiry race (WithDeadline expires while StreamCtx is still uncancelled):
	//      MUST abort mid-stream via http.ErrAbortHandler (NOT clean HTTP chunked EOF) and emit lease_expired!
	authMu.Lock()
	curStreamCtx = context.Background()
	curExpiresAt = time.Now().UTC().Add(150 * time.Millisecond)
	authMu.Unlock()
	expReq, _ := http.NewRequest(http.MethodGet, "https://api.openai.test:"+itoaPort(openaiPort)+"/v1/stream-expiring", nil)
	expReq.Header.Set("Authorization", "Bearer "+openaiPH)
	expClient := newGuestTLSClient(t, ln.Addr(), ca.CertPEM())
	expResp, err := expClient.Do(expReq)
	if err != nil {
		t.Fatalf("expiring SSE stream open failed: %v", err)
	}
	expReader := bufio.NewReader(expResp.Body)
	line, err = expReader.ReadString('\n')
	if err != nil || !strings.Contains(line, "chunk1") {
		expResp.Body.Close()
		t.Fatalf("expected first chunk on expiring SSE stream, got %q err=%v", line, err)
	}
	_, expReadErr := io.ReadAll(expReader)
	expResp.Body.Close()
	if expReadErr == nil {
		t.Fatal("mid-stream lease expiry sent clean HTTP chunked EOF instead of aborting stream")
	}

	// 14. Verify audit events contain expected allow/deny reasons and ZERO secret/placeholder/path leaks!
	events := getAuditEvents("sbx-transparent-1")
	if len(events) < 12 {
		t.Fatalf("expected rich audit trail, got %d events", len(events))
	}
	reasons := make(map[string]int)
	for _, ev := range events {
		reasons[ev.Reason]++
	}
	for _, wantReason := range []string{
		"allowed",
		"placeholder_mismatch",
		"cross_route_placeholder_exfiltration",
		"host_sni_mismatch",
		"route_not_granted",
		"sni_not_granted",
		"method_not_allowed",
		"path_not_allowed",
		"ssrf_blocked",
		"body_too_large",
		"revoked",
		"lease_expired",
	} {
		if reasons[wantReason] == 0 {
			t.Fatalf("missing expected audit reason %q in %+v", wantReason, reasons)
		}
	}
	auditJSON, _ := json.Marshal(events)
	auditText := string(auditJSON)
	for _, forbidden := range []string{realOpenAISecret, realGitHubSecret, realDirectSecret, openaiPH, staticGitHubPH, openaiSecFile, githubSecFile} {
		if strings.Contains(auditText, forbidden) {
			t.Fatalf("audit JSON leaked sensitive value %q!", forbidden)
		}
	}
}

func itoaPort(p uint16) string {
	return net.JoinHostPort("", stringFromUint16(p))[1:]
}

func stringFromUint16(p uint16) string {
	var buf [6]byte
	i := len(buf)
	for p > 0 {
		i--
		buf[i] = byte('0' + p%10)
		p /= 10
	}
	return string(buf[i:])
}

func TestSystemIPResolverUnmapsIPv4OnlyAndRejectsAAAA4In6(t *testing.T) {
	mappedLoopback := netip.MustParseAddr("::ffff:127.0.0.1")
	mappedMetadata := netip.MustParseAddr("::ffff:169.254.169.254")
	allowLoopback := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}

	// 1. Linux /etc/hosts IPv4 entry returned as ::ffff:127.0.0.1 on "ip4" is unmapped cleanly to 127.0.0.1.
	resHosts := systemIPResolver{base: IPResolverFunc(func(_ context.Context, network, _ string) ([]netip.Addr, error) {
		if network == "ip4" {
			return []netip.Addr{mappedLoopback}, nil
		}
		return nil, errors.New("no AAAA record")
	})}
	addrs, err := resHosts.LookupNetIP(context.Background(), "ip", "api.demo.internal")
	if err != nil || len(addrs) != 1 || addrs[0] != netip.MustParseAddr("127.0.0.1") || addrs[0].Is4In6() {
		t.Fatalf("expected unmapped 127.0.0.1 from ip4 lookup, got %v err=%v", addrs, err)
	}
	if err := ValidateDestinationIP(addrs[0], nil, nil, true, allowLoopback); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("unmapped /etc/hosts loopback bypassed hard floor: %v", err)
	}

	// 2. Malicious DNS AAAA ::ffff:127.0.0.1 or ::ffff:169.254.169.254 on "ip6" is NOT unmapped and STILL fails closed!
	for _, tc := range []struct {
		name string
		v6   netip.Addr
	}{
		{"aaaa_4in6_loopback", mappedLoopback},
		{"aaaa_4in6_metadata", mappedMetadata},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resEvil := systemIPResolver{base: IPResolverFunc(func(_ context.Context, network, _ string) ([]netip.Addr, error) {
				if network == "ip4" {
					return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
				}
				return []netip.Addr{tc.v6}, nil
			})}
			dialFn := newRouteDialer("evil.example.test", "443", nil, nil, true, allowLoopback, resEvil, time.Second, dialDependencies{})
			if _, dialErr := dialFn(context.Background(), "tcp", "evil.example.test:443"); !errors.Is(dialErr, ErrSSRFBlocked) {
				t.Fatalf("expected ErrSSRFBlocked for AAAA %s, got %v", tc.v6, dialErr)
			}
		})
	}

	// 3. Real net.DefaultResolver lookup of /etc/hosts "localhost" returns unmapped 127.0.0.1 (never ::ffff:127.0.0.1).
	realAddrs, err := (systemIPResolver{}).LookupNetIP(context.Background(), "ip", "localhost")
	if err != nil || len(realAddrs) == 0 {
		t.Fatalf("real systemIPResolver failed on localhost: %v", err)
	}
	for _, ip := range realAddrs {
		if ip.Is4In6() {
			t.Fatalf("real systemIPResolver leaked 4-in-6 address for localhost: %s", ip)
		}
	}
}
