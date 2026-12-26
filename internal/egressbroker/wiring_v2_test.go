package egressbroker

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestBrokerProviderConfigJSON(t *testing.T) {
	cfg := Config{
		Routes: []CredentialRouteConfig{{Name: "repo", Origin: "https://repo.example.test"}},
		CredentialProvider: &RemoteCredentialProviderConfig{
			SocketPath: "/run/provider.sock", Timeout: time.Second, RefreshMargin: 2 * time.Second,
			MaxCacheEntries: 4, TLSConfig: &tls.Config{}, Now: time.Now,
		},
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"routes":             []any{map[string]any{"name": "repo", "origin": "https://repo.example.test"}},
		"credentialProvider": map[string]any{"socketPath": "/run/provider.sock", "timeout": 1e9, "refreshMargin": 2e9, "maxCacheEntries": 4.0},
	}
	if !reflect.DeepEqual(fields, want) {
		t.Fatalf("unexpected broker JSON: %s", data)
	}
	var decoded Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&decoded); err != nil {
		t.Fatal(err)
	}
	cfg.CredentialProvider.Now, cfg.CredentialProvider.TLSConfig = nil, nil
	if !reflect.DeepEqual(decoded, cfg) {
		t.Fatal("provider configuration did not round-trip")
	}
	for _, field := range []string{"tlsConfig", "now", "unexpected"} {
		dec := json.NewDecoder(strings.NewReader(`{"credentialProvider":{"` + field + `":null}}`))
		dec.DisallowUnknownFields()
		if dec.Decode(&Config{}) == nil {
			t.Errorf("accepted non-config field %q", field)
		}
	}
	if err := ValidateConfigFiles(decoded); err != nil {
		t.Fatalf("provider-backed route should not require a local secret or live socket: %v", err)
	}
	decoded.Routes = nil
	norm, err := NormalizeConfig(decoded)
	if err != nil {
		t.Fatal(err)
	}
	decoded.CredentialProvider.SocketPath = "relative"
	if norm.CredentialProvider.SocketPath != "/run/provider.sock" || !errors.Is(ValidateConfigFields(decoded), ErrCredentialProviderConfigInvalid) {
		t.Fatal("provider-only config was aliased or not validated")
	}
}

func TestBrokerProviderRouteValidation(t *testing.T) {
	cfg := Config{Routes: []CredentialRouteConfig{{Name: "repo", Origin: "https://repo.example.test"}}}
	if err := ValidateConfigFields(cfg); err == nil || err.Error() != "credential route secretFile must be a canonical absolute host path" {
		t.Fatalf("missing credential source: %v", err)
	}
	cfg.CredentialProvider = &RemoteCredentialProviderConfig{SocketPath: "/run/provider.sock"}
	for _, r := range []CredentialRouteConfig{
		{RequirePlaceholder: "guest"}, {EnvVar: "REPO_KEY"}, {HeaderName: "Host"},
		{SecretFile: "/run/key"}, {SecretFile: "relative", HeaderName: "X-Key"},
	} {
		r.Name, r.Origin = "repo", "https://repo.example.test"
		cfg.Routes[0] = r
		if err := ValidateConfigFields(cfg); err == nil {
			t.Errorf("accepted invalid route: %+v", r)
		}
	}
	rule := DynamicRoute{Host: "repo.example.test", ProviderRoute: "repo", Headers: make(map[string][]byte)}
	for i := range MaxDynamicHeadersPerHost {
		rule.Headers["X-Field-"+strconv.Itoa(i)] = []byte("value")
	}
	routes, err := ValidateDynamicRoutes([]DynamicRoute{rule})
	if err != nil {
		t.Fatal(err)
	}
	ClearDynamicRoutes(routes)
	rule.Headers["X-Extra"] = []byte("value")
	if _, err := ValidateDynamicRoutes([]DynamicRoute{rule}); err == nil {
		t.Fatal("provider route bypassed the dynamic header limit")
	}
	rule.ProviderRoute, rule.Headers = "bad/name", nil
	if _, err := ValidateDynamicRoutes([]DynamicRoute{rule}); err == nil {
		t.Fatal("accepted invalid provider route name")
	}
}

func wiringGuest(t *testing.T, b *Broker, dynamic ...DynamicRoute) *http.Client {
	t.Helper()
	t.Cleanup(b.Close)
	ca, err := GenerateEphemeralCA("sb-wire")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.Close)
	routes, err := ValidateDynamicRoutes(dynamic)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ClearDynamicRoutes(routes) })
	auth := func(ctx context.Context) (AuthGrant, error) {
		return AuthGrant{
			SandboxID: "sb-wire", Owner: core.ExecutionOwner{Generation: 1}, CA: ca,
			AllowedRoutes: b.RouteNames(), DynamicRoutes: CloneDynamicRoutes(routes),
			ExpiresAt: time.Now().Add(time.Hour), StreamCtx: ctx,
		}, nil
	}
	ln, err := ListenSlot(SlotBrokerListenerConfig{
		ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"), PinnedPeer: netip.MustParseAddr("127.0.0.1"),
		TLSConfig: b.TLSConfigForSlot(auth), Handler: b.HandlerForSlot(auth), MaxInFlight: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	client := newGuestTLSClient(t, ln.Addr(), ca.CertPEM())
	client.Timeout = 5 * time.Second
	return client
}

func wiringResolver(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr(fixtureUpstreamIP)}, nil
}

func TestBrokerUnixProvider(t *testing.T) {
	const staticHost, dynamicHost = "repo.example.test", "api.example.test"
	now := time.Now()
	var offline atomic.Bool
	var calls, forwarded atomic.Int32
	path := rpcTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req CredentialRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		if req.SandboxID != "sb-wire" || req.Method != http.MethodGet ||
			!((req.Host == staticHost && req.Route == "repo") || (req.Host == dynamicHost && req.Route == "api")) {
			t.Errorf("incorrect credential request: %+v", req)
		}
		if offline.Load() {
			http.Error(w, "provider-private-error", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"headerName": "Authorization", "headerValue": "Bearer " + req.Route + "-test-token", "expiresAt": now.Add(time.Minute),
		})
	})
	upstream, port, caFile := startDomainTLSUpstream(t, t.TempDir(), "ca.pem", []string{staticHost, dynamicHost}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		want := "Prefix Bearer repo-test-token"
		if r.TLS.ServerName == dynamicHost {
			want = "Bearer api-test-token"
			if v := r.Header.Values("X-Tenant"); len(v) != 1 || v[0] != "Token tenant-secret" {
				t.Error("dynamic header was not replaced")
			}
		}
		if v := r.Header.Values("Authorization"); len(v) != 1 || v[0] != want {
			t.Error("unexpected upstream credential")
		}
		if r.Header.Get("Accept-Encoding") != "" {
			t.Error("guest compression preferences reached the credentialed upstream")
		}
		auth := r.Header.Get("Authorization")
		token := auth[strings.LastIndexByte(auth, ' ')+1:]
		w.Header().Add("X-Echo", auth)
		w.Header().Add("X-Echo", token+"/"+token)
		if r.TLS.ServerName == dynamicHost {
			w.Header().Set("X-Tenant", r.Header.Get("X-Tenant")+"/tenant-secret")
		}
		io.WriteString(w, auth+"/"+token)
		if r.TLS.ServerName == dynamicHost {
			io.WriteString(w, "/"+r.Header.Get("X-Tenant")+"/tenant-secret")
		}
	}))
	origin := "https://" + staticHost + ":" + itoaPort(port)
	b, err := NewBroker(Config{
		CredentialProvider: &RemoteCredentialProviderConfig{SocketPath: path}, DynamicCAFile: caFile,
		Routes: []CredentialRouteConfig{{
			Name: "repo", Origin: origin, HeaderPrefix: "Prefix ", CAFile: caFile,
			AllowPrivateUpstream: true, AllowedPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix(fixtureUpstreamIP + "/32")},
		}},
	}, Options{Resolver: IPResolverFunc(wiringResolver), DialContext: fixtureUpstreamDial, Clock: func() time.Time {
		if offline.Load() {
			return now.Add(time.Minute)
		}
		return now
	}})
	if err != nil {
		t.Fatal(err)
	}
	// Dynamic rules always use 443; direct their TLS connections to the ephemeral test port.
	b.dynamic.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
	}
	client := wiringGuest(t, b, DynamicRoute{Host: dynamicHost, ProviderRoute: "api", Headers: map[string][]byte{
		"X-Tenant": []byte("Token tenant-secret"), "authorization": []byte("overridden"),
	}})
	request := func(url string, status int, want string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header["Authorization"] = []string{"guest", "duplicate"}
		req.Header.Set("X-Tenant", "guest")
		req.Header.Set("Accept-Encoding", "gzip, br")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status || strings.TrimSpace(string(body)) != want {
			t.Fatalf("%s: status=%d, unexpected body or read error: %v", url, resp.StatusCode, err)
		}
		if status == 200 {
			first := "Prefix [REDACTED]"
			if url != origin {
				first = "[REDACTED]"
				if resp.Header.Get("X-Tenant") != "[REDACTED]/[REDACTED]" {
					t.Error("dynamic credential echoed in response header")
				}
			}
			if !reflect.DeepEqual(resp.Header.Values("X-Echo"), []string{first, "[REDACTED]/[REDACTED]"}) {
				t.Error("provider credential not redacted from every header value")
			}
		}
	}
	for range 2 {
		request(origin, 200, "Prefix [REDACTED]/[REDACTED]")
		request("https://"+dynamicHost, 200, "[REDACTED]/[REDACTED]/[REDACTED]/[REDACTED]")
	}
	if calls.Load() != 2 {
		t.Fatalf("expected one RPC per route, got %d", calls.Load())
	}
	offline.Store(true) // Advance the broker clock past cache reuse without sleeping.
	for _, url := range []string{origin, "https://" + dynamicHost} {
		request(url, 503, `{"code":503,"message":"egress broker credential unavailable"}`)
	}
	if calls.Load() != 4 || forwarded.Load() != 4 {
		t.Fatalf("failed refresh did not fail closed: RPCs=%d forwarded=%d", calls.Load(), forwarded.Load())
	}
	b.Close()
	_, err = b.provider.Resolve(t.Context(), rpcTestRequest)
	checkRPCError(t, err, ErrCredentialProviderClosed)
}

func TestBrokerProviderOverrideAndHeaderMismatch(t *testing.T) {
	var calls atomic.Int32
	path := rpcTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.WriteString(w, rpcTestReply)
	})
	provider := rpcTestProvider(t, RemoteCredentialProviderConfig{SocketPath: path})
	for i, remote := range []*RemoteCredentialProviderConfig{nil, {SocketPath: "/run/unused.sock"}} {
		route := CredentialRouteConfig{Name: "repo-" + strconv.Itoa(i), Origin: "https://repo.example.test", HeaderName: "X-Expected"}
		cfg := Config{Routes: []CredentialRouteConfig{route}, CredentialProvider: remote}
		b, err := NewBroker(cfg, Options{CredentialProvider: provider})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := wiringGuest(t, b).Get(route.Origin)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable || calls.Load() != int32(i+1) {
			t.Fatal("override was not used or its mismatched header was accepted")
		}
		b.Close()
	}
	checkRPCSuccess(t, provider, rpcTestRequest) // Caller-owned provider must remain open.
}

func TestBrokerMissingDynamicProvider(t *testing.T) {
	b, err := NewBroker(Config{}, Options{AllowEmptyRoutes: true})
	if err != nil {
		t.Fatal(err)
	}
	client := wiringGuest(t, b, DynamicRoute{Host: "repo.example.test", ProviderRoute: "repo"})
	resp, err := client.Get("https://repo.example.test")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("missing provider: status %d", resp.StatusCode)
	}
}

func TestBrokerSplitResponseRedaction(t *testing.T) {
	const secret = "ghs_secret_token_12345"
	const payload = "prefix:" + secret + ":suffix"
	for _, framing := range []string{"chunked", "content-length"} {
		t.Run(framing, func(t *testing.T) {
			dir := t.TempDir()
			release := make(chan struct{})
			_, port, caFile := startDomainTLSUpstream(t, dir, "ca.pem", []string{"echo.example.test"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Key") != secret {
					t.Error("file credential not injected")
				}
				if framing == "content-length" {
					w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
				}
				w.Header().Set("X-"+strings.ToUpper(secret), "unexpected")
				w.Header().Set("X-Redact-Value", secret)
				switch r.URL.Path {
				case "/encoded":
					w.Header().Set("Content-Encoding", "gzip")
					w.Header().Set("X-Echo", secret)
					return
				case "/cut":
					io.WriteString(w, "prefix:"+secret)
					w.(http.Flusher).Flush()
					panic(http.ErrAbortHandler)
				case "/empty":
					w.WriteHeader(http.StatusNoContent)
					return
				case "/cached":
					w.WriteHeader(http.StatusNotModified)
					return
				}
				if r.Method == http.MethodHead {
					return
				}
				io.WriteString(w, "prefix:ghs_secret")
				w.(http.Flusher).Flush()
				select {
				case <-release:
					io.WriteString(w, "_token_12345:suffix")
				case <-r.Context().Done():
				}
			}))
			origin := "https://echo.example.test:" + itoaPort(port)
			b, err := NewBroker(Config{Routes: []CredentialRouteConfig{{
				Name: "echo", Origin: origin, HeaderName: "X-Key", CAFile: caFile,
				SecretFile:           writeSecretFile(t, dir, "key", secret, 0o600),
				AllowPrivateUpstream: true, AllowedPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix(fixtureUpstreamIP + "/32")},
			}}}, Options{Resolver: IPResolverFunc(wiringResolver), DialContext: fixtureUpstreamDial})
			if err != nil {
				t.Fatal(err)
			}
			client := wiringGuest(t, b)
			if framing == "content-length" {
				resp, err := client.Head(origin)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.ContentLength != int64(len(payload)) {
					t.Fatal("HEAD lost the upstream representation length")
				}
				for path, status := range map[string]int{"/empty": http.StatusNoContent, "/cached": http.StatusNotModified} {
					resp, err := client.Get(origin + path)
					if err != nil {
						t.Fatal(err)
					}
					resp.Body.Close()
					if resp.StatusCode != status || len(resp.TransferEncoding) != 0 {
						t.Fatalf("%s: unexpected status %d or framing %v", path, resp.StatusCode, resp.TransferEncoding)
					}
				}
			}
			resp, err := client.Get(origin)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK || resp.ContentLength != -1 || !reflect.DeepEqual(resp.TransferEncoding, []string{"chunked"}) {
				t.Fatalf("unexpected response framing: status=%d length=%d encoding=%v", resp.StatusCode, resp.ContentLength, resp.TransferEncoding)
			}
			if resp.Header.Get("X-"+secret) != "" || resp.Header.Get("X-Redact-Value") != "[REDACTED]" {
				t.Fatal("HTTP response header redaction failed")
			}

			// The upstream cannot finish until the guest receives the safe prefix.
			prefix := make([]byte, len("prefix:"))
			if _, err := io.ReadFull(resp.Body, prefix); err != nil || string(prefix) != "prefix:" {
				t.Fatalf("safe prefix was not streamed: %v", err)
			}
			close(release)
			rest, err := io.ReadAll(resp.Body)
			if err != nil || string(rest) != "[REDACTED]:suffix" {
				t.Fatalf("split secret was not redacted cleanly: %v", err)
			}

			encoded, err := client.Get(origin + "/encoded")
			if err != nil {
				t.Fatal(err)
			}
			encoded.Body.Close()
			if encoded.StatusCode != http.StatusBadGateway || encoded.Header.Get("X-Echo") != "" {
				t.Fatal("relayed an unsolicited encoded response")
			}

			cut, err := client.Get(origin + "/cut")
			if err != nil {
				t.Fatal(err)
			}
			defer cut.Body.Close()
			partial, err := io.ReadAll(cut.Body)
			if !errors.Is(err, io.ErrUnexpectedEOF) || string(partial) != "prefix:[REDACTED]" {
				t.Fatalf("upstream disconnect did not abort the redacted stream: %v", err)
			}
		})
	}
}

func TestBrokerRulesEnvelope(t *testing.T) {
	if _, err := NewBroker(Config{}, Options{AllowEmptyRoutes: true, EnvelopeKey: []byte("short")}); err == nil {
		t.Fatal("accepted a short envelope key")
	}
	for _, cluster := range []string{"", "cluster-a"} {
		key := bytes.Repeat([]byte{7}, RulesEnvelopeKeySize)
		b, err := NewBroker(Config{}, Options{AllowEmptyRoutes: true, NodeID: "node-a", ClusterID: cluster, EnvelopeKey: key})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(b.Close)
		if !b.HasEnvelopeKey() {
			t.Fatal("configured key unavailable")
		}
		routes := []DynamicRoute{{Host: "repo.example.test", Port: 443, ProviderRoute: "repo"}}
		envelope, err := b.SealDynamicRoutes("sb-a", routes)
		if err != nil {
			t.Fatal(err)
		}
		got, err := b.OpenDynamicRoutes("sb-a", envelope)
		if err != nil || !reflect.DeepEqual(got, routes) {
			t.Fatalf("provider-only route did not round-trip: %v", err)
		}
		ClearDynamicRoutes(got)
		if _, err := b.OpenDynamicRoutes("sb-b", envelope); err == nil {
			t.Fatal("opened envelope in a different sandbox")
		}
		owned := b.envelopeKey
		b.Close()
		if b.HasEnvelopeKey() || !bytes.Equal(owned, make([]byte, RulesEnvelopeKeySize)) {
			t.Fatal("broker retained its envelope key on close")
		}
		if cluster == "" {
			cluster = "node-a"
		}
		got, err = OpenDynamicRoutes(key, cluster, "sb-a", envelope)
		if err != nil {
			t.Fatalf("wrong cluster binding or caller key wiped: %v", err)
		}
		ClearDynamicRoutes(got)
	}
}
