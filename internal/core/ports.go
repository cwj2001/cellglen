package core

import (
	"cmp"
	"errors"
	"slices"
)

const EnvdPort = 49983

// PortMapping is one member of an execution's immutable, whole-set allocation.
// Guest ports are ordered; host ports are private node-owned reservations.
type PortMapping struct {
	GuestPort int `json:"guestPort"`
	HostPort  int `json:"hostPort"`
}

var errPortDeclaration = errors.New("invalid HTTP port declarations")
var errPortMapping = errors.New("invalid execution port mappings")

// DeclaredGuestPorts owns and canonicalizes the operator's application ports,
// adding the separately protected envd endpoint. Duplicate declarations reject.
func DeclaredGuestPorts(httpPorts []int) ([]int, error) {
	ports := make([]int, len(httpPorts)+1)
	copy(ports, httpPorts)
	for _, port := range httpPorts {
		if port < 1 || port > 65535 || port == EnvdPort {
			return nil, errPortDeclaration
		}
	}
	ports[len(httpPorts)] = EnvdPort
	slices.Sort(ports)
	if !ValidGuestPorts(ports) {
		return nil, errPortDeclaration
	}
	return ports, nil
}

// ValidGuestPorts checks a captured or persisted canonical declaration set.
// Validation never sorts untrusted persisted data or silently removes members.
func ValidGuestPorts(ports []int) bool {
	previous, envd := 0, false
	for _, port := range ports {
		if port <= previous || port > 65535 {
			return false
		}
		envd = envd || port == EnvdPort
		previous = port
	}
	return envd
}

func ValidatePortMappings(ports []PortMapping) error {
	var hosts [1024]uint64
	previous, envd := 0, false
	for _, port := range ports {
		if port.GuestPort <= previous || port.GuestPort > 65535 || port.HostPort < 1 || port.HostPort > 65535 {
			return errPortMapping
		}
		word, bit := port.HostPort/64, uint(port.HostPort%64)
		if hosts[word]&(uint64(1)<<bit) != 0 {
			return errPortMapping
		}
		hosts[word] |= uint64(1) << bit
		envd = envd || port.GuestPort == EnvdPort
		previous = port.GuestPort
	}
	if !envd {
		return errPortMapping
	}
	return nil
}

func (s Instance) HostPort(guestPort int) (int, bool) {
	n, ok := slices.BinarySearchFunc(s.Ports, guestPort, func(mapping PortMapping, guest int) int {
		return cmp.Compare(mapping.GuestPort, guest)
	})
	if !ok {
		return 0, false
	}
	return s.Ports[n].HostPort, true
}

func (s Instance) GuestPorts() []int {
	ports := make([]int, len(s.Ports))
	for n, port := range s.Ports {
		ports[n] = port.GuestPort
	}
	return ports
}
