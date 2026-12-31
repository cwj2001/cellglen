package worker

import (
	"context"
	"net"
	"net/http"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

const vsockEnvdAddrSuffix = ".vsock:49983"

// NewVsockHTTPTransport creates an HTTP connection pool for one VM. Close
// the returned mux to release both active streams and idle connections.
func NewVsockHTTPTransport(udsPath string, guestCID uint32, opts ...firecracker.VsockOption) (*http.Transport, *firecracker.VsockMux, error) {
	mux, err := firecracker.NewVsockMux(udsPath, guestCID, opts...)
	if err != nil {
		return nil, nil, err
	}
	return mux.NewHTTPTransport(), mux, nil
}

type fcGuestVsock struct {
	tr  *http.Transport
	mux *firecracker.VsockMux
}

// Only a durable no-NIC reservation may create a mux. Evicting connections
// leaves that fact intact so a paused guest never falls back to TCP on wake.
func (f *Firecracker) markVsockLocked(nativeID string) {
	if f.vsocks == nil {
		f.vsocks = make(map[string]*fcGuestVsock)
	}
	if _, ok := f.vsocks[nativeID]; !ok {
		f.vsocks[nativeID] = nil
	}
}

func (f *Firecracker) usesVsock(sid string) bool {
	nativeID := f.resolveRunBinding(sid).nativeID
	f.netMu.RLock()
	defer f.netMu.RUnlock()
	_, ok := f.vsocks[nativeID]
	return ok
}

// VsockTransport returns the current sandbox's pool, or nil for a TCP guest.
func (f *Firecracker) VsockTransport(sid string) (*http.Transport, error) {
	nativeID := f.resolveRunBinding(sid).nativeID
	f.netMu.RLock()
	v, ok := f.vsocks[nativeID]
	f.netMu.RUnlock()
	if !ok {
		return nil, nil
	}
	if v != nil {
		return v.tr, nil
	}
	f.netMu.Lock()
	defer f.netMu.Unlock()
	if v, ok = f.vsocks[nativeID]; !ok {
		return nil, net.ErrClosed
	}
	if v == nil {
		path, err := firecracker.HostVsockUDSPath(f.jailStateDir, nativeID)
		if err != nil {
			return nil, err
		}
		tr, mux, err := NewVsockHTTPTransport(path, firecracker.VsockMinGuestCID)
		if err != nil {
			return nil, err
		}
		v = &fcGuestVsock{tr, mux}
		f.vsocks[nativeID] = v
	}
	return v.tr, nil
}

func (f *Firecracker) EvictVsock(sid string) {
	nativeID := f.resolveRunBinding(sid).nativeID
	f.netMu.Lock()
	v := f.vsocks[nativeID]
	if v != nil {
		f.vsocks[nativeID] = nil
	}
	f.netMu.Unlock()
	if v != nil {
		_ = v.mux.Close()
	}
}

// Startup clones the worker transport. Keep the dial decision on the clone
// and never send a guest token to DNS or TCP after an eviction.
func (f *Firecracker) configureGuestTransport(tr *http.Transport) {
	f.w.guestAddr = f.directPeerEndpoint
	f.w.usesVsock = f.usesVsock
	tcp := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		id, vsock := strings.CutSuffix(address, vsockEnvdAddrSuffix)
		if !vsock {
			return tcp(ctx, network, address)
		}
		guest, err := f.VsockTransport(id)
		if err != nil {
			return nil, err
		}
		if guest == nil {
			return nil, net.ErrClosed
		}
		return guest.DialContext(ctx, network, address)
	}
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
