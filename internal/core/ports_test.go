package core

import (
	"net/netip"
	"slices"
	"testing"
)

func TestPortMappingsRequireWholeDistinctCanonicalSet(t *testing.T) {
	valid := []PortMapping{{GuestPort: 8080, HostPort: 30001}, {GuestPort: EnvdPort, HostPort: 30002}}
	if err := ValidatePortMappings(valid); err != nil {
		t.Fatal(err)
	}
	for name, ports := range map[string][]PortMapping{
		"missing envd":    {{GuestPort: 8080, HostPort: 30001}},
		"duplicate host":  {{GuestPort: 8080, HostPort: 30001}, {GuestPort: EnvdPort, HostPort: 30001}},
		"duplicate guest": {{GuestPort: EnvdPort, HostPort: 30001}, {GuestPort: EnvdPort, HostPort: 30002}},
		"unordered guest": {{GuestPort: EnvdPort, HostPort: 30001}, {GuestPort: 8080, HostPort: 30002}},
		"unassigned host": {{GuestPort: EnvdPort, HostPort: 0}},
		"out of range":    {{GuestPort: EnvdPort, HostPort: 65536}},
	} {
		t.Run(name, func(t *testing.T) {
			if ValidatePortMappings(ports) == nil {
				t.Fatal("invalid allocation became an executable mapping")
			}
		})
	}
	instance := Instance{Ports: valid}
	if port, ok := instance.HostPort(8080); !ok || port != 30001 {
		t.Fatal("application mapping was not selected")
	}
	if _, ok := instance.HostPort(8081); ok {
		t.Fatal("undeclared port acquired an allocation")
	}
	if instance.RawURL() != "http://127.0.0.1:30002" {
		t.Fatal("internal envd addressing selected the application listener")
	}
}

func TestDirectGuestPortMappings(t *testing.T) {
	direct := []PortMapping{{GuestPort: 1}, {GuestPort: EnvdPort}, {GuestPort: 65535}}
	legacy := []PortMapping{{GuestPort: 1, HostPort: 30001}, {GuestPort: EnvdPort, HostPort: 30002}}
	if !IsDirectPortMappings(direct) || IsDirectPortMappings(legacy) || IsDirectPortMappings(nil) ||
		ValidateGuestPortMappings(direct) != nil || ValidateGuestPortMappings(legacy) != nil || ValidatePortMappings(direct) == nil {
		t.Fatal("direct and legacy allocations were not distinguished")
	}
	for name, ports := range map[string][]PortMapping{
		"empty":          nil,
		"missing envd":   {{GuestPort: 8080}},
		"duplicate":      {{GuestPort: EnvdPort}, {GuestPort: EnvdPort}},
		"unordered":      {{GuestPort: EnvdPort}, {GuestPort: 8080}},
		"zero":           {{GuestPort: 0}, {GuestPort: EnvdPort}},
		"too high":       {{GuestPort: EnvdPort}, {GuestPort: 65536}},
		"direct first":   {direct[0], legacy[1]},
		"legacy first":   {legacy[0], direct[1]},
		"duplicate host": {legacy[0], {GuestPort: EnvdPort, HostPort: 30001}},
	} {
		if ValidateGuestPortMappings(ports) == nil {
			t.Errorf("accepted %s mappings", name)
		}
	}
	i := Instance{Ports: direct}
	if port, ok := i.HostPort(EnvdPort); ok || port != 0 || i.RawURL() != "" {
		t.Fatal("a direct guest acquired a loopback endpoint")
	}
	peer := netip.MustParseAddr("10.200.0.3")
	if u, ok := i.PeerURL(peer, EnvdPort); !ok || u != "http://10.200.0.3:49983" {
		t.Fatalf("envd peer URL = %q, %v", u, ok)
	}
	if u, ok := (Instance{Ports: legacy}).PeerURL(peer, 1); !ok || u != "http://10.200.0.3:1" {
		t.Fatalf("legacy guest peer URL = %q, %v", u, ok)
	}
	for _, port := range []int{0, 8080, 65536} {
		if u, ok := i.PeerURL(peer, port); ok || u != "" || i.HasGuestPort(port) {
			t.Errorf("unpublished guest port %d has URL %q", port, u)
		}
	}
	for _, invalid := range []netip.Addr{{}, netip.MustParseAddr("::1"), netip.MustParseAddr("::ffff:10.200.0.3"), netip.MustParseAddr("fe80::1%eth0")} {
		if u, ok := i.PeerURL(invalid, EnvdPort); ok || u != "" {
			t.Errorf("invalid peer %s has URL %q", invalid, u)
		}
	}
}

func TestHTTPDeclarationsOwnTheirCanonicalCapture(t *testing.T) {
	input := []int{60000, 8080}
	ports, err := DeclaredGuestPorts(input)
	if err != nil || !slices.Equal(ports, []int{8080, EnvdPort, 60000}) {
		t.Fatalf("invalid captured declarations: %v", err)
	}
	input[0] = 9090
	if !slices.Equal(ports, []int{8080, EnvdPort, 60000}) {
		t.Fatal("operator slice mutation changed accepted declarations")
	}
	for _, input := range [][]int{{EnvdPort}, {8080, 8080}, {0}, {-1}, {65536}} {
		if _, err := DeclaredGuestPorts(input); err == nil {
			t.Fatal("ambiguous or invalid application declaration was accepted")
		}
	}
	if ValidGuestPorts([]int{60000, EnvdPort}) || ValidGuestPorts([]int{8080}) {
		t.Fatal("persisted declaration validation normalized or invented a member")
	}
}
