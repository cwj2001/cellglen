package firecracker

import (
	"encoding/json"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
)

func TestSlotBrokerBindingForMatchesSlotTopology(t *testing.T) {
	for _, slot := range []int{1, 128, 32767} {
		dnsB, err := SlotDNSBindingFor(slot)
		if err != nil {
			t.Fatalf("slot %d DNS binding: %v", slot, err)
		}
		brokerB, err := SlotBrokerBindingFor(slot)
		if err != nil {
			t.Fatalf("slot %d broker binding: %v", slot, err)
		}
		if brokerB.Slot != slot || brokerB.Device != dnsB.Device ||
			brokerB.ListenAddr.Addr() != dnsB.ListenAddr.Addr() ||
			brokerB.ListenAddr.Port() != CredentialBrokerPort ||
			brokerB.PeerAddr != dnsB.PeerAddr {
			t.Fatalf("slot %d broker binding mismatch: broker=%+v dns=%+v", slot, brokerB, dnsB)
		}
	}
	if CredentialBrokerPort != 18080 {
		t.Fatalf("expected fixed broker port 18080, got %d", CredentialBrokerPort)
	}
	for _, bad := range []int{-1, 0, 32768} {
		if _, err := SlotBrokerBindingFor(bad); err == nil {
			t.Fatalf("accepted out-of-range slot %d", bad)
		}
	}
}

func TestDecodeJailConfigAcceptsAndValidatesCredentialRoutes(t *testing.T) {
	raw := []byte(`{
		"uidBase": 100000,
		"slots": 16,
		"nodeUID": 1000,
		"home": "/srv/cellglen/home",
		"firecracker": "/usr/local/bin/firecracker",
		"kernel": "/srv/cellglen/vmlinux",
		"cgroupRoot": "/sys/fs/cgroup/cellglen",
		"stateDir": "/run/cellglen",
		"maxCaptureMiB": 512,
		"controlAddresses": ["192.0.2.10"],
		"egress": {
			"version": 1,
			"mode": "deny",
			"credentialRoutes": ["openai", "github"],
			"ipv6": {"enabled": false}
		}
	}`)
	cfg, err := DecodeJailConfig(raw)
	if err != nil {
		t.Fatalf("valid broker JailConfig rejected: %v", err)
	}
	if len(cfg.Egress.CredentialRoutes) != 2 || cfg.Egress.CredentialRoutes[0] != "github" || cfg.Egress.CredentialRoutes[1] != "openai" {
		t.Fatalf("unexpected canonical credentialRoutes: %+v", cfg.Egress.CredentialRoutes)
	}

	var badMap map[string]any
	_ = json.Unmarshal(raw, &badMap)
	badMap["egress"].(map[string]any)["credentialRoutes"] = []string{"../escape"}
	badBytes, _ := json.Marshal(badMap)
	if _, err := DecodeJailConfig(badBytes); err == nil {
		t.Fatal("accepted invalid credential route slug in JailConfig")
	}
}

func TestDecodeNetworkPlanCredentialBrokerPorts(t *testing.T) {
	ceiling := egress.Ceiling{
		Version:          egress.SchemaVersion,
		Mode:             egress.Deny,
		CredentialRoutes: []string{"openai", "internal"},
	}
	captured, err := egress.Resolve(ceiling, egress.Request{
		Native: &egress.Selection{
			Mode:             egress.Deny,
			CredentialRoutes: []string{"openai", "internal"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	noRoutes, err := egress.Resolve(ceiling, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}

	// Valid multi-port plan sorts and deduplicates ports.
	validRaw, err := json.Marshal(NetworkPlan{
		Policy:                captured,
		CredentialBrokerPorts: []uint16{19443, 443, 443, 8443},
	})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := DecodeNetworkPlan(validRaw)
	if err != nil {
		t.Fatalf("valid multi-port NetworkPlan rejected: %v", err)
	}
	if len(plan.CredentialBrokerPorts) != 3 || plan.CredentialBrokerPorts[0] != 443 || plan.CredentialBrokerPorts[1] != 8443 || plan.CredentialBrokerPorts[2] != 19443 {
		t.Fatalf("unexpected canonical broker ports: %v", plan.CredentialBrokerPorts)
	}

	// Reject ports when no credential routes are granted.
	noRouteRaw, _ := json.Marshal(NetworkPlan{Policy: noRoutes, CredentialBrokerPorts: []uint16{443}})
	if _, err := DecodeNetworkPlan(noRouteRaw); err == nil {
		t.Fatal("accepted credentialBrokerPorts without credentialRoutes")
	}

	// Reject port 0 and port 53 (slot DNS proxy).
	for _, badPort := range []uint16{0, 53} {
		raw, _ := json.Marshal(NetworkPlan{Policy: captured, CredentialBrokerPorts: []uint16{badPort}})
		if _, err := DecodeNetworkPlan(raw); err == nil {
			t.Fatalf("accepted forbidden broker port %d", badPort)
		}
	}

	// Reject collision with hostStoragePorts.
	collideRaw, _ := json.Marshal(NetworkPlan{
		Policy:                captured,
		HostStoragePorts:      []uint16{8443},
		CredentialBrokerPorts: []uint16{443, 8443},
	})
	if _, err := DecodeNetworkPlan(collideRaw); err == nil {
		t.Fatal("accepted credentialBrokerPorts colliding with hostStoragePorts")
	}

	// Reject > MaxCredentialBrokerPorts ports.
	tooMany := make([]uint16, egress.MaxCredentialBrokerPorts+1)
	for i := range tooMany {
		tooMany[i] = uint16(8000 + i)
	}
	tooManyRaw, _ := json.Marshal(NetworkPlan{Policy: captured, CredentialBrokerPorts: tooMany})
	if _, err := DecodeNetworkPlan(tooManyRaw); err == nil {
		t.Fatal("accepted more than MaxCredentialBrokerPorts")
	}
}
