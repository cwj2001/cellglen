package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestFirecrackerUpdateNetworkDispatchDisposition(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "networks"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, script := range map[string]string{
		"sudo":   "#!/bin/sh\nshift\nexec \"$@\"\n",
		"helper": "#!/bin/sh\n[ \"$1\" = net-update ] || exit 2\ncat >/dev/null\necho 'update failed after dispatch' >&2\nexit 1\n",
	} {
		if err := os.WriteFile(filepath.Join(home, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", home+":"+os.Getenv("PATH"))
	f := &Firecracker{w: &Worker{config: Config{Home: home, Helper: filepath.Join(home, "helper"), OperationTimeoutSeconds: 5}}}
	i := core.Instance{ID: "vm"}
	if err := f.writeNetwork(i.ID, fcNetwork{Index: 1}); err != nil {
		t.Fatal(err)
	}
	policy, err := egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err = f.UpdateNetwork(ctx, i, policy, BrokerInitData{})
	var started interface{ NativeStarted() bool }
	var cleanup interface{ CleanupComplete() bool }
	if !errors.Is(err, context.Canceled) || !errors.Is(err, firecracker.ErrNetworkHelperNotDispatched) ||
		!errors.As(err, &started) || started.NativeStarted() || !errors.As(err, &cleanup) || !cleanup.CleanupComplete() {
		t.Fatalf("undispatched update did not report a clean refusal: %v", err)
	}

	_, _, err = f.UpdateNetwork(t.Context(), i, policy, BrokerInitData{})
	if err == nil || !strings.Contains(err.Error(), "update failed after dispatch") || errors.Is(err, firecracker.ErrNetworkHelperNotDispatched) {
		t.Fatalf("expected a dispatched helper failure, got %v", err)
	}
	if (errors.As(err, &started) && !started.NativeStarted()) || (errors.As(err, &cleanup) && cleanup.CleanupComplete()) {
		t.Fatalf("dispatched update incorrectly reported a clean refusal: %v", err)
	}
}

func TestFirecrackerUpdateNetworkRefusesOnlyProvenNoNIC(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "networks"), 0700); err != nil {
		t.Fatal(err)
	}
	policy, err := egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	f := &Firecracker{w: &Worker{config: Config{Home: home}}}
	for _, tc := range []struct {
		id        string
		record    *fcNetwork
		storage   string
		immutable bool
	}{
		{"air-gap", &fcNetwork{Index: 1, Vsock: true}, "none", true},
		{"missing", nil, "none", false},
		{"invalid-slot", &fcNetwork{Index: 32768, Vsock: true}, "none", false},
		{"with-nic", &fcNetwork{Index: 1, Vsock: true, TapName: "tap0"}, "none", false},
		{"requires-nic", &fcNetwork{Index: 1, Vsock: true}, "dataset", false},
	} {
		t.Run(tc.id, func(t *testing.T) {
			i := core.Instance{ID: tc.id, StorageMode: tc.storage, Egress: policy}
			if tc.record != nil {
				if err := f.writeNetwork(i.ID, *tc.record); err != nil {
					t.Fatal(err)
				}
			}
			_, _, err := f.UpdateNetwork(t.Context(), i, policy, BrokerInitData{})
			var immutable *ImmutableNetworkModeError
			if err == nil || errors.As(err, &immutable) != tc.immutable {
				t.Fatalf("want immutable refusal=%t, got %v", tc.immutable, err)
			}
		})
	}
}

func TestFirecrackerUndispatchedTeardownDoesNotConfirmCleanup(t *testing.T) {
	f := &Firecracker{w: &Worker{config: Config{Helper: "/helper"}}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := f.helper(ctx, "net-down", "--id", "vm", "--slot", "1")
	var cleanup interface{ CleanupComplete() bool }
	if !errors.Is(err, context.Canceled) || !errors.Is(err, firecracker.ErrNetworkHelperNotDispatched) || errors.As(err, &cleanup) {
		t.Fatalf("expected undispatched teardown without a cleanup disposition, got %v", err)
	}
}

func TestCheckEgressRestoreSupportsSixteenResolvers(t *testing.T) {
	for _, count := range []int{9, 16} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			ceiling := egress.Ceiling{Version: 1, Mode: egress.Allow}
			for i := 1; i <= count; i++ {
				ceiling.DNSServers = append(ceiling.DNSServers, netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i)))
			}
			enabled := true
			captured, err := egress.Resolve(ceiling, egress.Request{Internet: &enabled})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(firecracker.NetworkPlan{Policy: captured})
			if err != nil {
				t.Fatal(err)
			}
			bin := t.TempDir()
			helper := filepath.Join(bin, "helper")
			for name, script := range map[string]string{"sudo": "#!/bin/sh\nshift\nexec \"$@\"\n", "helper": "#!/bin/sh\ncat >/dev/null\nprintf '%s' \"$EGRESS_PLAN\"\n"} {
				if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
			t.Setenv("EGRESS_PLAN", string(raw))
			f := &Firecracker{w: &Worker{config: Config{Helper: helper}}}
			if err := f.CheckEgressRestore(context.Background(), "restore", captured, "none", core.Storage{}); err != nil {
				t.Fatalf("compatible capture with %d resolvers refused: %v", count, err)
			}
		})
	}
}

func TestCheckEgressRestorePreservesDomainAndProtectedExceptions(t *testing.T) {
	ceiling := egress.Ceiling{
		Version:    egress.SchemaVersion,
		Mode:       egress.Allowlist,
		DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		Domains: []egress.DomainRule{
			{Domain: "*.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}},
		},
		ProtectedAllow: []egress.Rule{
			{CIDR: netip.MustParsePrefix("10.42.7.8/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}},
		},
	}
	yes := true
	captured, err := egress.Resolve(ceiling, egress.Request{Internet: &yes})
	if err != nil {
		t.Fatal(err)
	}
	// Narrowed destination ceiling without ProtectedAllow must refuse restore.
	narrowCeiling := ceiling
	narrowCeiling.ProtectedAllow = nil
	narrowed, err := egress.Resolve(narrowCeiling, egress.Request{Internet: &yes})
	if err != nil {
		t.Fatal(err)
	}

	bin := t.TempDir()
	helper := filepath.Join(bin, "helper")
	for name, script := range map[string]string{
		"sudo":   "#!/bin/sh\nshift\nexec \"$@\"\n",
		"helper": "#!/bin/sh\ncat >/dev/null\nprintf '%s' \"$EGRESS_PLAN\"\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	f := &Firecracker{w: &Worker{config: Config{Helper: helper}}}

	compatRaw, err := json.Marshal(firecracker.NetworkPlan{Policy: captured})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("EGRESS_PLAN", string(compatRaw))
	if err := f.CheckEgressRestore(context.Background(), "restore-domain", captured, "none", core.Storage{}); err != nil {
		t.Fatalf("compatible domain capture refused: %v", err)
	}

	narrowRaw, err := json.Marshal(firecracker.NetworkPlan{Policy: narrowed})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("EGRESS_PLAN", string(narrowRaw))
	if err := f.CheckEgressRestore(context.Background(), "restore-domain", captured, "none", core.Storage{}); err == nil {
		t.Fatal("incompatible domain capture without destination ProtectedAllow was accepted")
	}
}

func TestCheckEgressRestorePreservesCredentialRoutes(t *testing.T) {
	ceiling := egress.Ceiling{
		Version:          egress.SchemaVersion,
		Mode:             egress.Deny,
		CredentialRoutes: []string{"github", "openai"},
	}
	captured, err := egress.Resolve(ceiling, egress.Request{
		Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"openai"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	narrowed, err := egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}

	bin := t.TempDir()
	helper := filepath.Join(bin, "helper")
	for name, script := range map[string]string{
		"sudo":   "#!/bin/sh\nshift\nexec \"$@\"\n",
		"helper": "#!/bin/sh\ncat >/dev/null\nprintf '%s' \"$EGRESS_PLAN\"\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	f := &Firecracker{w: &Worker{config: Config{Helper: helper}}}

	compatRaw, _ := json.Marshal(firecracker.NetworkPlan{Policy: captured})
	t.Setenv("EGRESS_PLAN", string(compatRaw))
	if err := f.CheckEgressRestore(context.Background(), "restore-broker", captured, "none", core.Storage{}); err != nil {
		t.Fatalf("compatible credentialRoutes capture refused: %v", err)
	}

	narrowRaw, _ := json.Marshal(firecracker.NetworkPlan{Policy: narrowed})
	t.Setenv("EGRESS_PLAN", string(narrowRaw))
	if err := f.CheckEgressRestore(context.Background(), "restore-broker", captured, "none", core.Storage{}); err == nil {
		t.Fatal("credentialRoutes capture accepted when destination omitted route")
	}
}

func TestGuestNetworkCredentialOnlyDNSFreshAndRestore(t *testing.T) {
	g := newGuestNetworkFixture(t)
	ceiling := egress.Ceiling{
		Version:          egress.SchemaVersion,
		Mode:             egress.Deny,
		CredentialRoutes: []string{"openai"},
	}
	policy, err := egress.Resolve(ceiling, egress.Request{
		Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"openai"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	i := core.Instance{
		ID:          guestNetworkTestID,
		StorageMode: "none",
		AccessToken: strings.Repeat("b", 64),
		Egress:      policy,
		Ports:       []core.PortMapping{{GuestPort: core.EnvdPort}},
	}
	f := g.engine(t)
	if err := f.w.initializeFresh(context.Background(), i); err != nil {
		t.Fatal(err)
	}
	if err := f.bootstrapGuestNetwork(context.Background(), i, guestSlot(policy, 2), false); err != nil {
		t.Fatalf("fresh credential-only guest network bootstrap failed: %v", err)
	}
	wantResolv := "options timeout:1 attempts:1 ndots:1\nnameserver 172.30.0.1\n"
	if got := g.read(t, "etc/resolv.conf"); got != wantResolv {
		t.Fatalf("fresh credential-only resolv.conf = %q, want %q", got, wantResolv)
	}

	// Overwrite guest resolv.conf and verify restore rewrites it to 172.30.0.1 for credential routes!
	if err := os.WriteFile(filepath.Join(g.root, "etc/resolv.conf"), []byte("nameserver 8.8.8.8\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := f.bootstrapGuestNetwork(context.Background(), i, guestSlot(policy, 3), true); err != nil {
		t.Fatalf("restore credential-only guest network bootstrap failed: %v", err)
	}
	if got := g.read(t, "etc/resolv.conf"); got != wantResolv {
		t.Fatalf("restored credential-only resolv.conf = %q, want %q", got, wantResolv)
	}
}

func TestBrokerFreshInitAndRestoreCASync(t *testing.T) {
	token := strings.Repeat("d", 64)
	openaiPH := "cg_ph_" + strings.Repeat("a", 24)
	githubPH := "cg_ph_" + strings.Repeat("b", 24)
	const caPEM = "-----BEGIN CERTIFICATE-----\nMIIBTEST\n-----END CERTIFICATE-----\n"

	var initPayload map[string]any
	var caUpdates []map[string]any

	client := &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/init":
			if err := json.NewDecoder(r.Body).Decode(&initPayload); err != nil {
				t.Errorf("decode /init: %v", err)
			}
			return &http.Response{
				StatusCode: http.StatusNoContent,
				Header:     http.Header{"X-Envd-Process-Env-Mode": []string{"explicit-v1"}},
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		case "/broker/ca":
			user, pass, ok := r.BasicAuth()
			if !ok || user != "root" || pass != "" || r.Header.Get("X-Access-Token") != token {
				t.Errorf("unauthenticated /broker/ca call: ok=%v user=%q token=%q", ok, user, r.Header.Get("X-Access-Token"))
			}
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode /broker/ca: %v", err)
			}
			caUpdates = append(caUpdates, body)
			return &http.Response{
				StatusCode: http.StatusNoContent,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
			return nil, nil
		}
	})}

	w := &Worker{client: client}
	inst := core.Instance{
		ID:          "sbx-broker-init",
		StorageMode: "none",
		AccessToken: token,
		Ports:       []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24985}},
		EnvVars:     map[string]string{"USER_VAR": "keep", "CUSTOM_KEY": "explicit-user-val"},
	}

	err := w.initializeFreshWithBroker(context.Background(), inst, BrokerInitData{
		CAPEM: caPEM,
		EnvVars: map[string]string{
			"OPENAI_API_KEY": openaiPH,
			"CUSTOM_KEY":     "should-not-overwrite",
		},
	})
	if err != nil {
		t.Fatalf("initializeFreshWithBroker failed: %v", err)
	}
	if initPayload["brokerCA"] != caPEM {
		t.Fatalf("expected brokerCA in /init payload, got %#v", initPayload["brokerCA"])
	}
	envMap, _ := initPayload["envVars"].(map[string]any)
	if envMap["USER_VAR"] != "keep" || envMap["CUSTOM_KEY"] != "explicit-user-val" {
		t.Fatalf("unexpected /init user envVars: %#v", envMap)
	}
	if _, mixed := envMap["OPENAI_API_KEY"]; mixed {
		t.Fatalf("broker placeholder should be sent via brokerEnvVars, not merged into user envVars: %#v", envMap)
	}
	brokerEnvMap, _ := initPayload["brokerEnvVars"].(map[string]any)
	if brokerEnvMap["OPENAI_API_KEY"] != openaiPH || brokerEnvMap["CUSTOM_KEY"] != "should-not-overwrite" {
		t.Fatalf("unexpected /init brokerEnvVars: %#v", brokerEnvMap)
	}
	// Original Instance.EnvVars MUST remain untouched (never persisted with ephemeral placeholders!).
	if _, leaked := inst.EnvVars["OPENAI_API_KEY"]; leaked {
		t.Fatalf("initializeFreshWithBroker mutated core.Instance.EnvVars: %+v", inst.EnvVars)
	}

	// Rotate CA + placeholder env vars on restore.
	if err := w.syncBrokerCA(context.Background(), inst, token, caPEM, map[string]string{"GITHUB_TOKEN": githubPH}); err != nil {
		t.Fatalf("syncBrokerCA install/rotate failed: %v", err)
	}
	// Purge CA on non-broker restore (empty caPem omits envVars).
	if err := w.syncBrokerCA(context.Background(), inst, token, "", map[string]string{"IGNORED": "val"}); err != nil {
		t.Fatalf("syncBrokerCA purge failed: %v", err)
	}
	if len(caUpdates) != 2 {
		t.Fatalf("expected 2 /broker/ca calls, got %d", len(caUpdates))
	}
	if caUpdates[0]["caPem"] != caPEM {
		t.Fatalf("rotate update missing caPem: %#v", caUpdates[0])
	}
	rotateEnv, _ := caUpdates[0]["envVars"].(map[string]any)
	if rotateEnv["GITHUB_TOKEN"] != githubPH {
		t.Fatalf("rotate update missing placeholder envVars: %#v", caUpdates[0])
	}
	if caUpdates[1]["caPem"] != "" {
		t.Fatalf("purge update should send empty caPem: %#v", caUpdates[1])
	}
	if _, hasEnv := caUpdates[1]["envVars"]; hasEnv {
		t.Fatalf("purge update should omit envVars: %#v", caUpdates[1])
	}
}

func TestRefreshBrokerCAPinsLiveReceiptAndDoesNotFollowRedirects(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "networks"), 0700); err != nil {
		t.Fatal(err)
	}
	i := core.Instance{ID: "renew-vm", AccessToken: strings.Repeat("t", 64),
		Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24985}}}
	var err error
	i.Egress, err = egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny, CredentialRoutes: []string{"test"}},
		egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"test"}}})
	if err != nil {
		t.Fatal(err)
	}
	const slot = 3
	receipt := firecracker.NetworkReceipt{Version: 1, Birth: "renew-birth", BootID: "00000000-0000-0000-0000-000000000001",
		NamespaceDevice: 2, NamespaceInode: 3, Generation: 1, CompilerVersion: egress.CompilerVersion, PolicyDigest: i.Egress.Digest,
		PlanDigest: strings.Repeat("a", 64), EnforcementDigest: strings.Repeat("b", 64)}
	peer, err := firecracker.SlotPeerAddr(slot)
	if err != nil {
		t.Fatal(err)
	}
	host := netip.AddrPortFrom(peer, core.EnvdPort).String()
	init := BrokerInitData{CAPEM: "public-pem", EnvVars: map[string]string{"TEST_TOKEN": "cg_ph_fixture"}}
	var requests int
	client := &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
		requests++
		user, password, ok := r.BasicAuth()
		if r.Method != http.MethodPost || r.URL.Scheme != "http" || r.URL.Host != host || r.URL.Path != "/broker/ca" ||
			!ok || user != "root" || password != "" || r.Header.Get("X-Access-Token") != i.AccessToken ||
			r.Header.Get("Content-Type") != "application/json" {
			t.Fatal("renewal request did not use the authenticated host-only guest endpoint")
		}
		var body struct {
			CAPEM   string            `json:"caPem"`
			EnvVars map[string]string `json:"envVars"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil || body.CAPEM != init.CAPEM || len(body.EnvVars) != 1 || body.EnvVars["TEST_TOKEN"] != init.EnvVars["TEST_TOKEN"] {
			t.Fatal("renewal request carried unexpected data")
		}
		res := &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}
		if requests == 2 {
			res.StatusCode = http.StatusTemporaryRedirect
			res.Header = http.Header{"Location": {"http://elsewhere.invalid/broker/ca"}}
		}
		return res, nil
	})}
	f := &Firecracker{w: &Worker{config: Config{Home: home}, client: client}}
	if err := f.writeNetwork(i.ID, fcNetwork{Index: slot, Receipt: receipt}); err != nil {
		t.Fatal(err)
	}
	if err := f.RefreshBrokerCA(t.Context(), i, slot, receipt, init); err != nil {
		t.Fatal(err)
	}
	if err := f.RefreshBrokerCA(t.Context(), i, slot, receipt, init); err == nil || requests != 2 {
		t.Fatal("renewal followed or accepted a guest redirect")
	}
	replacement := receipt
	replacement.Generation++
	if err := f.writeNetwork(i.ID, fcNetwork{Index: slot, Receipt: replacement}); err != nil {
		t.Fatal(err)
	}
	if err := f.RefreshBrokerCA(t.Context(), i, slot, receipt, init); err == nil || requests != 2 {
		t.Fatal("renewal contacted a guest after its applied receipt changed")
	}
}

func TestGuestNetworkIPv6CredentialRestoreAndStrippedResolverRestore(t *testing.T) {
	// 1. IPv6 credential-enabled restore succeeds without failing on existing run/platform-network.
	g := newGuestNetworkFixture(t)
	cidrRule := egress.Rule{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}
	ipv6Ceiling := egress.Ceiling{
		Version:          egress.SchemaVersion,
		Mode:             egress.Allowlist,
		Rules:            []egress.Rule{cidrRule},
		IPv6:             egress.IPv6{Enabled: true},
		DNSServers:       []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		CredentialRoutes: []string{"openai"},
	}
	credPolicy, err := egress.Resolve(ipv6Ceiling, egress.Request{
		Native: &egress.Selection{
			Mode:             egress.Allowlist,
			Rules:            []egress.Rule{cidrRule},
			CredentialRoutes: []string{"openai"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !credPolicy.IPv6 || len(credPolicy.DNS) == 0 {
		t.Fatalf("expected IPv6 and upstream DNS on resolved credential allowlist policy: %+v", credPolicy)
	}
	i := core.Instance{
		ID:          guestNetworkTestID,
		StorageMode: "none",
		AccessToken: strings.Repeat("c", 64),
		Egress:      credPolicy,
		Ports:       []core.PortMapping{{GuestPort: core.EnvdPort}},
	}
	f := g.engine(t)
	if err := f.w.initializeFresh(context.Background(), i); err != nil {
		t.Fatal(err)
	}
	if err := f.bootstrapGuestNetwork(context.Background(), i, guestSlot(credPolicy, 4), false); err != nil {
		t.Fatalf("fresh IPv6 credential bootstrap failed: %v", err)
	}
	// Restore into a new slot with IPv6 + CredentialRoutes MUST succeed (run/platform-network already exists!).
	if err := f.bootstrapGuestNetwork(context.Background(), i, guestSlot(credPolicy, 5), true); err != nil {
		t.Fatalf("restored IPv6 credential bootstrap crashed: %v", err)
	}
	wantSlotDNS := "options timeout:1 attempts:1 ndots:1\nnameserver 172.30.0.1\n"
	if got := g.read(t, "etc/resolv.conf"); got != wantSlotDNS {
		t.Fatalf("restored IPv6 credential resolv.conf = %q, want %q", got, wantSlotDNS)
	}

	// 2. Credential-stripped restore of an allowlist+DNS parent replaces stale 172.30.0.1 with policy.DNS!
	strippedPolicy, err := egress.StripCredentialRoutes(credPolicy)
	if err != nil {
		t.Fatal(err)
	}
	iStripped := i
	iStripped.Egress = strippedPolicy
	if err := f.bootstrapGuestNetwork(context.Background(), iStripped, guestSlot(strippedPolicy, 6), true); err != nil {
		t.Fatalf("credential-stripped allowlist restore failed: %v", err)
	}
	wantRestoredDNS := "options timeout:1 attempts:1 ndots:1\nnameserver 192.0.2.53\n"
	if got := g.read(t, "etc/resolv.conf"); got != wantRestoredDNS {
		t.Fatalf("stripped allowlist restore kept stale 172.30.0.1: got %q, want %q", got, wantRestoredDNS)
	}

	// 3. Deny-mode parent (empty policy.DNS) stripped restore replaces stale 172.30.0.1 with 127.0.0.1.
	if err := os.WriteFile(filepath.Join(g.root, "etc/resolv.conf"), []byte(wantSlotDNS), 0644); err != nil {
		t.Fatal(err)
	}
	denyCeiling := egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny, CredentialRoutes: []string{"openai"}}
	denyPolicy, err := egress.Resolve(denyCeiling, egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"openai"}}})
	if err != nil {
		t.Fatal(err)
	}
	denyStripped, err := egress.StripCredentialRoutes(denyPolicy)
	if err != nil {
		t.Fatal(err)
	}
	iDeny := i
	iDeny.Egress = denyStripped
	if err := f.bootstrapGuestNetwork(context.Background(), iDeny, guestSlot(denyStripped, 7), true); err != nil {
		t.Fatalf("credential-stripped deny restore failed: %v", err)
	}
	wantLoopbackDNS := "options timeout:1 attempts:1 ndots:1\nnameserver 127.0.0.1\n"
	if got := g.read(t, "etc/resolv.conf"); got != wantLoopbackDNS {
		t.Fatalf("stripped deny restore resolv.conf = %q, want %q", got, wantLoopbackDNS)
	}

	// 4. User-edited resolv.conf without 172.30.0.1 is STILL preserved on stripped restore.
	userResolv := "nameserver 192.0.2.99\n# custom user resolver\n"
	if err := os.WriteFile(filepath.Join(g.root, "etc/resolv.conf"), []byte(userResolv), 0644); err != nil {
		t.Fatal(err)
	}
	if err := f.bootstrapGuestNetwork(context.Background(), iStripped, guestSlot(strippedPolicy, 8), true); err != nil {
		t.Fatalf("user-edited resolv.conf restore failed: %v", err)
	}
	if got := g.read(t, "etc/resolv.conf"); got != userResolv {
		t.Fatalf("stripped restore overwrote user-edited resolv.conf: got %q, want %q", got, userResolv)
	}
}
