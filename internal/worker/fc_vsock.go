package worker

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// NewVsockHTTPTransport creates an HTTP connection pool for one VM. Close
// the returned mux to release both active streams and idle connections.
func NewVsockHTTPTransport(udsPath string, guestCID uint32, opts ...firecracker.VsockOption) (*http.Transport, *firecracker.VsockMux, error) {
	mux, err := firecracker.NewVsockMux(udsPath, guestCID, opts...)
	if err != nil {
		return nil, nil, err
	}
	return mux.NewHTTPTransport(), mux, nil
}

// AirGappedSpec describes which instance features require a network device.
func (f *Firecracker) AirGappedSpec(i core.Instance) firecracker.AirGappedSpec {
	spec := firecracker.AirGappedSpec{Policy: i.Egress, GuestPorts: make([]int, len(i.Ports))}
	for idx, port := range i.Ports {
		spec.GuestPorts[idx] = port.GuestPort
	}
	// Eligibility only depends on presence, not the allocated host port.
	if i.StorageMode != "" && i.StorageMode != "none" {
		spec.HostStoragePorts = []uint16{0}
	}
	if i.Egress.HasBroker() {
		spec.CredentialBrokerPorts = []uint16{0}
	}
	return spec
}

// AirGappedEligible reports whether the VM can run with vsock alone.
func (f *Firecracker) AirGappedEligible(i core.Instance) bool {
	return firecracker.AirGappedEligibility(f.AirGappedSpec(i))
}

// DialAirGappedVsockTransport selects the reserved slot's CID when guestCID
// is zero. The HTTP transport opens streams lazily, without TCP fallback.
func (f *Firecracker) DialAirGappedVsockTransport(i core.Instance, udsPath string, guestCID uint32, opts ...firecracker.VsockOption) (*http.Transport, *firecracker.VsockMux, error) {
	if ok, reason := firecracker.ClassifyAirGapped(f.AirGappedSpec(i)); !ok {
		return nil, nil, fmt.Errorf("Firecracker instance is not air-gapped: %s", reason)
	}
	if guestCID == 0 {
		if !identifier.MatchString(i.ID) {
			return nil, nil, errors.New("invalid instance ID")
		}
		slot, err := f.slotForInstance(i.ID)
		if err != nil {
			return nil, nil, err
		}
		guestCID, err = firecracker.SlotGuestCID(slot)
		if err != nil {
			return nil, nil, err
		}
	}
	return NewVsockHTTPTransport(udsPath, guestCID, opts...)
}
