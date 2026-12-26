package egressbroker

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
)

func TestAdmitRoutesProjectsOneSnapshotAcrossReloads(t *testing.T) {
	tokFile := writeSecretFile(t, t.TempDir(), "token", "fixture-token", 0600)
	local := CredentialRouteConfig{
		Name: "local", Origin: "https://local.example.test", SecretFile: tokFile, HeaderName: "Authorization",
		EnvVar: "LOCAL_KEY", RequirePlaceholder: "local-placeholder",
	}
	b, err := NewBroker(Config{Routes: []CredentialRouteConfig{local}}, Options{
		StreamCredentialProvider: routeTestProvider(func(context.Context, CredentialRequest) (Credential, error) {
			return Credential{}, errors.New("admission must not resolve credentials")
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	old := CredentialRouteConfig{
		Name: "remote", Origin: "https://REMOTE.example.test:443", HeaderName: "Authorization",
		SecretRef: "old-key", EnvVar: "OLD_KEY", RequirePlaceholder: "old-placeholder",
	}
	next := old
	next.Origin, next.SecretRef, next.EnvVar, next.RequirePlaceholder = "https://remote.example.test:8443", "new-key", "NEW_KEY", "new-placeholder"
	publish := func(r CredentialRouteConfig) error {
		return b.ReplaceDynamicRoutes([]CredentialRouteConfig{r})
	}
	if err := publish(old); err != nil {
		t.Fatal(err)
	}
	names := []string{"remote", "local"}
	check := func(a RouteAdmission) {
		t.Helper()
		localGrant := egress.CredentialRouteGrant{Name: "local", Origin: "https://local.example.test"}
		if len(a.Grants) != 2 || a.Grants[0] != localGrant ||
			a.Placeholders["local"] != "local-placeholder" || a.EnvVars["LOCAL_KEY"] != "local-placeholder" {
			t.Fatalf("bad local projection (or projected a SecretFile): %+v", a)
		}
		g := a.Grants[1]
		switch g.Origin {
		case "https://remote.example.test":
			if g.Name == "remote" && g.SecretRef == "old-key" && slices.Equal(a.Ports, []uint16{443}) &&
				a.Placeholders["remote"] == "old-placeholder" && a.EnvVars["OLD_KEY"] == "old-placeholder" && len(a.EnvVars) == 2 {
				return
			}
		case "https://remote.example.test:8443":
			if g.Name == "remote" && g.SecretRef == "new-key" && slices.Equal(a.Ports, []uint16{443, 8443}) &&
				a.Placeholders["remote"] == "new-placeholder" && a.EnvVars["NEW_KEY"] == "new-placeholder" && len(a.EnvVars) == 2 {
				return
			}
		}
		t.Fatalf("admission mixed route-table generations: %+v", a)
	}

	captured, err := b.AdmitRoutes(names)
	if err != nil {
		t.Fatal(err)
	}
	check(captured)
	joined := make(chan error, 1)
	go func() {
		for range 32 {
			for _, r := range []CredentialRouteConfig{old, next} {
				if err := publish(r); err != nil {
					joined <- err
					return
				}
			}
		}
		joined <- nil
	}()
	t.Cleanup(func() {
		if err := <-joined; err != nil {
			t.Error(err)
		}
	})
	for range 64 {
		a, err := b.AdmitRoutes(names)
		if err != nil {
			t.Fatal(err)
		}
		check(a)
	}
	check(captured)
	if _, err := b.AdmitRoutes([]string{"local", "missing"}); err == nil {
		t.Fatal("partial selection succeeded for a missing route")
	}
}

func TestAdmitRoutesRejectsConflictingProjections(t *testing.T) {
	b, err := NewBroker(Config{}, Options{
		AllowEmptyRoutes: true,
		StreamCredentialProvider: routeTestProvider(func(context.Context, CredentialRequest) (Credential, error) {
			return Credential{}, errors.New("admission must not resolve credentials")
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	routes := make([]CredentialRouteConfig, egress.MaxCredentialBrokerPorts+1)
	names := make([]string, len(routes))
	for i := range routes {
		names[i] = fmt.Sprintf("route-%d", i)
		routes[i] = CredentialRouteConfig{
			Name: names[i], Origin: fmt.Sprintf("https://api.example.test:%d", 8443+i),
			SecretRef: "vault-key", HeaderName: "Authorization",
		}
	}
	routes[0].EnvVar, routes[1].EnvVar = "COLLISION", "COLLISION"
	if err := b.ReplaceDynamicRoutes(routes); err != nil {
		t.Fatal(err)
	}
	if _, err := b.AdmitRoutes(names[:2]); err == nil {
		t.Fatal("admission accepted conflicting guest environment mappings")
	}
	routes[1].EnvVar = "OTHER_KEY"
	if err := b.ReplaceDynamicRoutes(routes); err != nil {
		t.Fatal(err)
	}
	if _, err := b.AdmitRoutes(names); err == nil {
		t.Fatal("admission accepted too many distinct origin ports")
	}
	g, err := b.AdmitRoutes(names[:2])
	if err != nil {
		t.Fatal(err)
	}
	if ph := g.Placeholders[names[0]]; !strings.HasPrefix(ph, PlaceholderPrefix) || ph != g.EnvVars["COLLISION"] || ph == g.EnvVars["OTHER_KEY"] {
		t.Fatal("admission did not project independent generated placeholders to the guest")
	}
}

func TestStreamRouteProviderScope(t *testing.T) {
	const localHost, streamHost, sandboxHost = "local.example.test", "stream.example.test", "sandbox.example.test"
	_, port, caPath := startDomainTLSUpstream(t, t.TempDir(), "provider-ca.pem", []string{localHost, streamHost, sandboxHost},
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "" {
				t.Error("credential missing at upstream")
			}
			w.WriteHeader(http.StatusNoContent)
		}))
	pem, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	pins := []netip.Prefix{netip.MustParsePrefix(fixtureUpstreamIP + "/32")}
	local := CredentialRouteConfig{
		Name: "local", Origin: "https://" + net.JoinHostPort(localHost, itoaPort(port)), CAPEM: string(pem),
		HeaderName: "Authorization", SecretRef: "Local-Key", AllowPrivateUpstream: true, AllowedPrivateCIDRs: pins,
	}
	stream := local
	stream.Name, stream.Origin, stream.SecretRef = "stream", "https://"+net.JoinHostPort(streamHost, itoaPort(port)), "Stream-Key"

	for _, tc := range []struct {
		name          string
		streamEnabled bool
		streamFails   bool
	}{
		{name: "stream configured", streamEnabled: true},
		{name: "local fallback"},
		{name: "stream error does not fall back", streamEnabled: true, streamFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var localCalls, streamCalls []string
			provider := func(calls *[]string, fail bool) CredentialProvider {
				return routeTestProvider(func(_ context.Context, req CredentialRequest) (Credential, error) {
					*calls = append(*calls, req.Route)
					if fail {
						return Credential{}, errors.New("provider fixture failure")
					}
					return Credential{HeaderName: "Authorization", HeaderValue: []byte("fixture-token")}, nil
				})
			}
			opts := Options{
				Resolver: IPResolverFunc(wiringResolver), CredentialProvider: provider(&localCalls, false),
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					if addr == net.JoinHostPort(fixtureUpstreamIP, "443") {
						addr = net.JoinHostPort(fixtureUpstreamIP, itoaPort(port))
					}
					return fixtureUpstreamDial(ctx, network, addr)
				},
			}
			if tc.streamEnabled {
				opts.StreamCredentialProvider = provider(&streamCalls, tc.streamFails)
			}
			b, err := NewBroker(Config{
				Routes: []CredentialRouteConfig{local}, DynamicCAFile: caPath, DynamicAllowedPrivateCIDRs: pins,
			}, opts)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(b.Close)
			if err := b.ReplaceDynamicRoutes([]CredentialRouteConfig{stream}); err != nil {
				t.Fatal(err)
			}
			grant := admitTestGrant(t, b, AuthGrant{
				SandboxID: "sandbox", Owner: core.ExecutionOwner{Generation: 1}, ExpiresAt: time.Now().Add(time.Minute),
				AllowedRoutes: []string{"local", "stream"},
				DynamicRoutes: []DynamicRoute{{Host: sandboxHost, Port: 443, ProviderRoute: "sandbox-key"}},
			})
			handler := b.HandlerForSlot(func(context.Context) (AuthGrant, error) {
				live := grant
				live.DynamicRoutes = CloneDynamicRoutes(grant.DynamicRoutes)
				return live, nil
			})
			request := func(host, port string, status int) {
				t.Helper()
				r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				r.Host = net.JoinHostPort(host, port)
				r.TLS = &tls.ConnectionState{HandshakeComplete: true, ServerName: host}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				if w.Code != status {
					t.Fatalf("%s: got status %d, want %d", host, w.Code, status)
				}
			}
			request(localHost, itoaPort(port), http.StatusNoContent)
			request(sandboxHost, "443", http.StatusNoContent)
			streamStatus := http.StatusNoContent
			if tc.streamFails {
				streamStatus = http.StatusServiceUnavailable
			}
			request(streamHost, itoaPort(port), streamStatus)
			wantLocal := []string{"local-key", "sandbox-key"}
			var wantStream []string
			if tc.streamEnabled {
				wantStream = []string{"Stream-Key"}
			} else {
				wantLocal = append(wantLocal, "stream-key")
			}
			if !slices.Equal(localCalls, wantLocal) || !slices.Equal(streamCalls, wantStream) {
				t.Fatalf("provider calls: local=%v, stream=%v; want local=%v, stream=%v", localCalls, streamCalls, wantLocal, wantStream)
			}
		})
	}
}

func reloadTestRoute(name string) CredentialRouteConfig {
	return CredentialRouteConfig{Name: name, Origin: "https://" + name + ".example.test", Secretless: true}
}

func TestOverlappingRoutePreparationsPreserveBothHalves(t *testing.T) {
	for _, order := range []string{"local first", "stream first", "concurrent"} {
		t.Run(order, func(t *testing.T) {
			b, err := NewBroker(Config{Routes: []CredentialRouteConfig{reloadTestRoute("local-old")}}, Options{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(b.Close)
			if err := b.ReplaceDynamicRoutes([]CredentialRouteConfig{reloadTestRoute("stream-old")}); err != nil {
				t.Fatal(err)
			}
			var localCommit, streamCommit func()
			var localErr, streamErr error
			var prepares sync.WaitGroup
			prepares.Go(func() {
				localCommit, localErr = b.PrepareLocalRoutes([]CredentialRouteConfig{reloadTestRoute("local-new")})
			})
			prepares.Go(func() {
				streamCommit, streamErr = b.PrepareDynamicRoutes([]CredentialRouteConfig{reloadTestRoute("stream-new")})
			})
			prepares.Wait()
			if localErr != nil || streamErr != nil {
				t.Fatalf("prepare errors: local=%v stream=%v", localErr, streamErr)
			}
			assertRoutes := func(local, stream string) {
				t.Helper()
				if got := b.RouteNames(); !slices.Equal(got, []string{local, stream}) {
					t.Errorf("route names = %v, want [%s %s]", got, local, stream)
				}
			}
			assertRoutes("local-old", "stream-old")
			done, ready := make(chan struct{}), make(chan struct{}, 2)
			var readers sync.WaitGroup
			for range cap(ready) {
				readers.Go(func() {
					ready <- struct{}{}
					for {
						names := b.RouteNames()
						if len(names) != 2 || (names[0] != "local-old" && names[0] != "local-new") ||
							(names[1] != "stream-old" && names[1] != "stream-new") {
							t.Errorf("reader saw an incomplete or mixed route table: %v", names)
							return
						}
						select {
						case <-done:
							return
						default:
						}
					}
				})
			}
			for range cap(ready) {
				<-ready
			}
			switch order {
			case "local first":
				localCommit()
				assertRoutes("local-new", "stream-old")
				streamCommit()
			case "stream first":
				streamCommit()
				assertRoutes("local-old", "stream-new")
				localCommit()
			case "concurrent":
				var commits sync.WaitGroup
				commits.Go(localCommit)
				commits.Go(streamCommit)
				commits.Wait()
			}
			close(done)
			readers.Wait()
			assertRoutes("local-new", "stream-new")
		})
	}
}

func TestOverlappingRoutePreparationsRejectLateConflict(t *testing.T) {
	for _, localFirst := range []bool{true, false} {
		name := "stream wins"
		if localFirst {
			name = "local wins"
		}
		t.Run(name, func(t *testing.T) {
			b, err := NewBroker(Config{Routes: []CredentialRouteConfig{reloadTestRoute("local-old")}}, Options{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(b.Close)
			if err := b.ReplaceDynamicRoutes([]CredentialRouteConfig{reloadTestRoute("stream-old")}); err != nil {
				t.Fatal(err)
			}
			collision := []CredentialRouteConfig{reloadTestRoute("collision")}
			local, err := b.PrepareLocalRoutes(collision)
			if err != nil {
				t.Fatal(err)
			}
			stream, err := b.PrepareDynamicRoutes(collision)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"collision", "local-old"}
			if localFirst {
				local()
				stream()
				want[1] = "stream-old"
			} else {
				stream()
				local()
			}
			if got := b.RouteNames(); !slices.Equal(got, want) {
				t.Fatalf("conflicting commit changed live routes: got %v, want %v", got, want)
			}
		})
	}
}

type routeRetirementConn struct {
	net.Conn
	onClose func()
}

func (c routeRetirementConn) Close() error {
	err := c.Conn.Close()
	c.onClose()
	return err
}

func TestRetiredRouteTransportIdleCleanup(t *testing.T) {
	const host = "retired.example.test"
	_, port, caPath := startDomainTLSUpstream(t, t.TempDir(), "retired-ca.pem", []string{host},
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	pem, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	pins := []netip.Prefix{netip.MustParsePrefix(fixtureUpstreamIP + "/32")}
	for _, tc := range []struct {
		name  string
		flush func(*Broker)
	}{
		{"protect control addresses", func(b *Broker) { b.ProtectControlAddresses(pins) }},
		{"close broker", (*Broker).Close},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pickedRoute, release := make(chan struct{}), make(chan struct{})
			connClosed := make(chan struct{})
			b, err := NewBroker(Config{}, Options{
				AllowEmptyRoutes: true, Resolver: IPResolverFunc(wiringResolver),
				StreamCredentialProvider: routeTestProvider(func(ctx context.Context, _ CredentialRequest) (Credential, error) {
					close(pickedRoute)
					select {
					case <-release:
						return Credential{HeaderName: "Authorization", HeaderValue: []byte("fixture-token")}, nil
					case <-ctx.Done():
						return Credential{}, ctx.Err()
					}
				}),
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					c, err := fixtureUpstreamDial(ctx, network, addr)
					if err != nil {
						return nil, err
					}
					return routeRetirementConn{Conn: c, onClose: sync.OnceFunc(func() { close(connClosed) })}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(b.Close)
			route := CredentialRouteConfig{
				Name: "retired", Origin: "https://" + net.JoinHostPort(host, itoaPort(port)), CAPEM: string(pem),
				SecretRef: "retired-key", HeaderName: "Authorization", AllowPrivateUpstream: true, AllowedPrivateCIDRs: pins,
			}
			if err := b.ReplaceDynamicRoutes([]CredentialRouteConfig{route}); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
			r.Host = net.JoinHostPort(host, itoaPort(port))
			r.TLS = &tls.ConnectionState{HandshakeComplete: true, ServerName: host}
			w := httptest.NewRecorder()
			finished := make(chan struct{})
			grant := admitTestGrant(t, b, AuthGrant{SandboxID: "sandbox", Owner: core.ExecutionOwner{Generation: 1},
				AllowedRoutes: []string{route.Name}, ExpiresAt: time.Now().Add(time.Minute)})
			go func() {
				defer close(finished)
				b.HandlerForSlot(func(context.Context) (AuthGrant, error) { return grant, nil }).ServeHTTP(w, r)
			}()
			defer func() { cancel(); <-finished }()
			select {
			case <-pickedRoute:
			case <-ctx.Done():
				t.Fatal("request did not select the route")
			}
			if err := b.ReplaceDynamicRoutes(nil); err != nil {
				t.Fatal(err)
			}
			// The already-authorized request opens its connection after retirement.
			close(release)
			select {
			case <-finished:
			case <-ctx.Done():
				t.Fatal("retired route request did not complete")
			}
			if w.Code != http.StatusNoContent {
				t.Fatalf("retired route request got status %d", w.Code)
			}
			select {
			case <-connClosed:
				t.Fatal("expected a real idle connection in the retired pool before cleanup")
			default:
			}
			tc.flush(b)
			select {
			case <-connClosed:
			default:
				t.Fatal("cleanup left the retired pool's connection open")
			}
		})
	}
}
