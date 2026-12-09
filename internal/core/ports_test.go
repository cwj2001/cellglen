package core

import (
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
