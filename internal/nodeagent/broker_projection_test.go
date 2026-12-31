package nodeagent

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/worker"
)

const (
	projectionStaticEnv         = "STATIC_TEAM"
	projectionStaticPlaceholder = "fixture_static_team"
)

func projectionStaticRoute(t *testing.T) egressbroker.CredentialRouteConfig {
	t.Helper()
	return egressbroker.CredentialRouteConfig{
		Name: "team", Origin: "https://api.example.com:8443", HeaderName: "X-Api-Key",
		SecretFile: writeBrokerTestSecret(t, t.TempDir(), "team.secret", "fixture-team-secret"),
		EnvVar:     projectionStaticEnv, RequirePlaceholder: projectionStaticPlaceholder,
	}
}

func projectionRoutes(n int) []egressbroker.DynamicRoute {
	routes := []egressbroker.DynamicRoute{{Host: "api.example.com"}}
	for j := range n {
		if j == 32 {
			routes = append(routes, egressbroker.DynamicRoute{Host: "auth.example.com"})
		}
		route := &routes[len(routes)-1]
		route.Substitutions = append(route.Substitutions, egressbroker.PlaceholderSubstitution{
			Placeholder: fmt.Sprintf("fixture_dynamic_%03d", j),
			EnvVar:      fmt.Sprintf("DYNAMIC_%03d", j), Secret: []byte("fixture-dynamic-before"),
		})
	}
	return routes
}

func TestBrokerProjectionAdmissionUpdateAndDisconnect(t *testing.T) {
	h, base := autoPauseHarness(t, 12000, 12003)
	team := projectionStaticRoute(t)
	protected := team
	protected.Name, protected.Origin = "protected", "https://static.example.com"
	protected.EnvVar, protected.RequirePlaceholder = "node_tls_reject_unauthorized", "fixture_protected_env"
	replacement := team
	replacement.Name, replacement.Origin = "replacement", "https://replacement.example.com"
	replacement.EnvVar, replacement.RequirePlaceholder = "STATIC_REPLACEMENT", "fixture_static_replacement"
	h.cfg.EgressBroker = &egressbroker.Config{Routes: []egressbroker.CredentialRouteConfig{
		team, protected, replacement, {Name: "exact", Origin: "https://api.example.com:443", Secretless: true},
	}}
	eng := &updateNetworkTestEngine{domainLifecycleEngine: &domainLifecycleEngine{}, genByID: make(map[string]uint32)}
	backend := &struct {
		*suspensionStateEngine
		rulesPolicy
		networkUpdateEngine
	}{base, rulesPolicy{names: []string{"exact", "protected", "replacement", "team"}}, eng}
	startRemoteSuspensionHarness(t, h, backend, false)
	a := h.agent
	a.egressDNS.listen = loopbackDNSListen
	a.egressBroker.listen = loopbackBrokerListen
	ctx := t.Context()
	policy := egress.Request{NetworkPresent: true, AllowDomains: []string{"api.example.com", "auth.example.com"}, CredentialRoutes: []string{"team"}}
	create := h.request()
	create.Egress, create.DynamicCredentials = policy, projectionRoutes(63)
	i, err := h.client.Create(ctx, create)
	mustOK(t, err)
	assertFullProjection := func() string {
		t.Helper()
		init, err := a.BrokerInitFor(i.ID, []string{"team"})
		mustOK(t, err)
		if init.CAPEM == "" || len(init.EnvVars) != 64 || init.EnvVars[projectionStaticEnv] != projectionStaticPlaceholder {
			t.Fatal("unexpected guest broker projection")
		}
		if init.EnvVars["DYNAMIC_000"] != "fixture_dynamic_000" || init.EnvVars["DYNAMIC_062"] != "fixture_dynamic_062" {
			t.Fatal("dynamic environment keys did not reach the guest projection")
		}
		return init.CAPEM
	}
	assertFullProjection()
	update := func(id string, p egress.Request, routes []egressbroker.DynamicRoute) error {
		_, err := h.client.UpdateNetwork(ctx, UpdateNetworkRequest{ID: i.ID, OperationID: id, Egress: p, DynamicCredentials: routes})
		return err
	}
	mustOK(t, update("baseline", policy, projectionRoutes(63)))
	current, err := h.client.Instance(ctx, i.ID)
	mustOK(t, err)
	_, _, initial, stream := a.sandboxBrokerSessionWithCtx(i.ID)
	egressbroker.ClearDynamicRoutes(initial)
	for _, tc := range []struct {
		name   string
		route  string
		count  int
		change func(*egressbroker.PlaceholderSubstitution)
	}{
		{name: "too-many", route: "team", count: 64},
		{name: "env-name", route: "team", count: 1, change: func(s *egressbroker.PlaceholderSubstitution) { s.EnvVar = projectionStaticEnv }},
		{name: "placeholder-equal", route: "team", count: 1, change: func(s *egressbroker.PlaceholderSubstitution) { s.Placeholder = "FIXTURE_STATIC_TEAM" }},
		{name: "dynamic-contains-static", route: "team", count: 1, change: func(s *egressbroker.PlaceholderSubstitution) { s.Placeholder = "prefix_fixture_STATIC_team_suffix" }},
		{name: "static-contains-dynamic", route: "team", count: 1, change: func(s *egressbroker.PlaceholderSubstitution) { s.Placeholder = "fixture_static" }},
		{name: "exact-origin", route: "exact", count: 1},
		{name: "protected-static-env", route: "protected", count: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := policy
			p.CredentialRoutes = []string{tc.route}
			routes := projectionRoutes(tc.count)
			if tc.change != nil {
				tc.change(&routes[0].Substitutions[0])
			}
			q := h.request()
			q.Egress, q.DynamicCredentials = p, routes
			_, err := h.client.Create(ctx, q)
			if !egressProjectionRefused(err) {
				t.Fatalf("create must reject before admission: %v", err)
			}
			_, err = h.client.Instance(ctx, q.ID)
			if !errors.Is(err, ErrNotFound) {
				t.Fatalf("rejected create left an addressable instance: %v", err)
			}
			if err = update(tc.name, p, routes); !egressProjectionRefused(err) {
				t.Fatalf("update must reject before changing native state: %v", err)
			}
		})
	}
	after, err := h.client.Instance(ctx, i.ID)
	mustOK(t, err)
	eng.updMu.Lock()
	updateCalls := eng.updateCalls
	eng.updMu.Unlock()
	if after.Egress.Digest != current.Egress.Digest || updateCalls != 1 || stream.Err() != nil {
		t.Fatal("rejected updates changed policy, reached the native engine, or revoked the live session")
	}
	originalPEM := assertFullProjection()

	a.egressBroker.mu.Lock()
	binding := a.egressBroker.listeners["birth-"+i.ID]
	a.egressBroker.mu.Unlock()
	if binding == nil {
		t.Fatal("baseline network update did not bind the broker listener")
	}
	listener := binding.listener
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(originalPEM)) {
		t.Fatal("invalid sandbox CA")
	}
	trust := &tls.Config{RootCAs: roots, ServerName: "api.example.com", MinVersion: tls.VersionTLS12}
	connect := func(stage string) *tls.Conn {
		t.Helper()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", listener.Addr().String(), trust)
		if err != nil {
			t.Fatalf("%s: TLS handshake with the original guest CA: %v", stage, err)
		}
		return conn
	}
	conn := connect("before update")
	defer conn.Close()

	revised := policy
	revised.CredentialRoutes = []string{replacement.Name}
	rotated := projectionRoutes(1)
	rotated[0].Substitutions[0].Secret = []byte("fixture-dynamic-after")

	eng.updMu.Lock()
	eng.failNext = &worker.ImmutableNetworkModeError{}
	eng.updMu.Unlock()
	var refused *Error
	if err := update("rotate-refused", revised, rotated); !errors.As(err, &refused) || !NotAccepted(err) || refused.Code != "immutable_network_mode" {
		t.Fatalf("expected refusal after staging the replacement: %v", err)
	}
	if stream.Err() != nil || assertFullProjection() != originalPEM {
		t.Fatal("refused replacement altered the live session")
	}

	mustOK(t, update("rotate", revised, rotated))
	mustOK(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
	_, err = conn.Read(make([]byte, 1))
	var netErr net.Error
	if err == nil || errors.As(err, &netErr) && netErr.Timeout() || stream.Err() == nil {
		t.Fatalf("successful rotation did not disconnect the old broker stream: %v", err)
	}
	reconnected := connect("after changing named grants and rotating the dynamic credential")
	reconnected.Close()

	updated, err := h.client.Instance(ctx, i.ID)
	mustOK(t, err)
	if grants := updated.Egress.CredentialRouteGrants; len(grants) != 1 || grants[0].Name != replacement.Name || grants[0].Origin != replacement.Origin {
		t.Fatal("network update did not replace the named grant")
	}
	_, _, active, _ := a.sandboxBrokerSessionWithCtx(i.ID)
	defer egressbroker.ClearDynamicRoutes(active)
	if len(active) != 1 || len(active[0].Substitutions) != 1 ||
		active[0].Substitutions[0].Placeholder != "fixture_dynamic_000" || string(active[0].Substitutions[0].Secret) != "fixture-dynamic-after" {
		t.Fatal("rotation did not retain the explicit placeholder while replacing the broker secret")
	}
	guest, err := a.BrokerInitFor(i.ID, revised.CredentialRoutes)
	mustOK(t, err)
	want := map[string]string{"STATIC_REPLACEMENT": "fixture_static_replacement", "DYNAMIC_000": "fixture_dynamic_000"}
	eng.updMu.Lock()
	workerInit := eng.lastBroker
	eng.updMu.Unlock()
	if workerInit.CAPEM != originalPEM || guest.CAPEM != originalPEM ||
		!maps.Equal(want, workerInit.EnvVars) || !maps.Equal(want, guest.EnvVars) {
		t.Fatal("worker and guest must receive the original CA with only the replacement environment")
	}
	mustOK(t, update("omit-rules", revised, nil))
	guest, err = a.BrokerInitFor(i.ID, revised.CredentialRoutes)
	mustOK(t, err)
	if guest.CAPEM != originalPEM || !maps.Equal(guest.EnvVars, map[string]string{"STATIC_REPLACEMENT": "fixture_static_replacement"}) ||
		len(a.activeDynamicBrokerHosts(i.ID)) != 0 {
		t.Fatal("omitting rules did not preserve just the named route's projection and CA")
	}
	mustOK(t, update("disable-broker", egress.Request{}, nil))
	mustOK(t, update("reenable-broker", revised, nil))
	guest, err = a.BrokerInitFor(i.ID, revised.CredentialRoutes)
	mustOK(t, err)
	if guest.CAPEM == "" || guest.CAPEM == originalPEM {
		t.Fatal("re-enabling the broker must not reuse a retired CA")
	}
	mustOK(t, h.client.Remove(ctx, i.ID))
}

func egressProjectionRefused(err error) bool {
	var refusal *Error
	return errors.As(err, &refusal) && NotAccepted(err) && refusal.Code == "egress_not_permitted"
}

func TestSealedBrokerProjectionUsesImmutableGrantsOnReuseAndRecovery(t *testing.T) {
	h, base := autoPauseHarness(t, 12000, 12003)
	team := projectionStaticRoute(t)
	team.Origin = "https://static.example.com"
	h.cfg.EgressBroker = &egressbroker.Config{Routes: []egressbroker.CredentialRouteConfig{team}}
	h.cfg.DynamicRulesKey = bytes.Repeat([]byte{0x42}, 32)
	backend := &struct {
		*suspensionStateEngine
		rulesPolicy
	}{base, rulesPolicy{names: []string{"team"}}}
	startRemoteSuspensionHarness(t, h, backend, true)
	a := h.agent
	ctx := t.Context()
	q := rulesRequest(h)
	q.Egress.AllowDomains = append(q.Egress.AllowDomains, "static.example.com")
	q.Egress.CredentialRoutes = []string{"team"}
	q.DynamicCredentials = projectionRoutes(1)
	i, err := a.Create(ctx, q)
	mustOK(t, err)
	ca, err := a.BrokerInitFor(i.ID, []string{"team"})
	mustOK(t, err)
	check := func(want map[string]string) {
		t.Helper()
		init, err := a.BrokerRestoreFor(i.ID, []string{"team"})
		mustOK(t, err)
		if init.CAPEM == "" || !maps.Equal(init.EnvVars, want) {
			t.Fatal("restored guest environment did not match the static and dynamic authority")
		}
	}
	check(map[string]string{projectionStaticEnv: projectionStaticPlaceholder, "DYNAMIC_000": "fixture_dynamic_000"})

	// This formerly granted origin remains reserved if the configured name moves.
	team.Origin = "https://moved.example.com"
	commit, err := a.egressBroker.broker.PrepareLocalRoutes([]egressbroker.CredentialRouteConfig{team})
	mustOK(t, err)
	commit()
	bad := projectionRoutes(1)
	bad[0].Host = "static.example.com"
	sealed, err := a.egressBroker.broker.SealDynamicRoutes(i.ID, bad)
	mustOK(t, err)
	if a.restoreSuspensionBrokerSession(i, sealed) == nil {
		t.Fatal("session reuse accepted substitutions shadowing the captured, rather than current, static origin")
	}
	check(map[string]string{projectionStaticEnv: projectionStaticPlaceholder, "DYNAMIC_000": "fixture_dynamic_000"})

	newRoutes := suspensionRules(rulesSecret, 2)
	newSealed, err := a.egressBroker.broker.SealDynamicRoutes(i.ID, newRoutes)
	mustOK(t, err)
	mustOK(t, a.restoreSuspensionBrokerSession(i, newSealed))
	check(map[string]string{projectionStaticEnv: projectionStaticPlaceholder, rulesEnvName: rulesPlaceholder})
	reusedCA, err := a.BrokerRestoreFor(i.ID, []string{"team"})
	mustOK(t, err)
	if reusedCA.CAPEM != ca.CAPEM {
		t.Fatal("restoring into a resident session replaced its CA")
	}

	// Hibernate discards RAM. The same validation must run when the session is rebuilt.
	_, err = a.Suspend(ctx, i.ID, "hibernate", "sleep")
	mustOK(t, err)
	if a.restoreSuspensionBrokerSession(i, sealed) == nil {
		t.Fatal("session reconstruction accepted substitutions shadowing the captured static origin")
	}
	checkRulesSession(t, a, i.ID, "")
	_, err = a.Resume(ctx, i.ID, "wake")
	mustOK(t, err)
	check(map[string]string{projectionStaticEnv: projectionStaticPlaceholder, rulesEnvName: rulesPlaceholder})
	mustOK(t, a.Remove(ctx, i.ID))
}
