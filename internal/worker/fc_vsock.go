package worker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/sharedfs"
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

type fcGuestVsock struct {
	tr  *http.Transport
	mux *firecracker.VsockMux
}

// Only a durable no-NIC reservation may create a mux. Evicting connections
// leaves that fact intact so a paused guest never falls back to TCP on wake.
func (f *Firecracker) markVsockLocked(id string) {
	if f.vsocks == nil {
		f.vsocks = make(map[string]*fcGuestVsock)
	}
	if _, ok := f.vsocks[id]; !ok {
		f.vsocks[id] = nil
	}
}

func (f *Firecracker) usesVsock(id string) bool {
	f.netMu.RLock()
	defer f.netMu.RUnlock()
	_, ok := f.vsocks[id]
	return ok
}

// VsockTransport returns the current sandbox's pool, or nil for a TCP guest.
func (f *Firecracker) VsockTransport(id string) (*http.Transport, error) {
	f.netMu.RLock()
	v, ok := f.vsocks[id]
	f.netMu.RUnlock()
	if !ok {
		return nil, nil
	}
	if v != nil {
		return v.tr, nil
	}
	f.netMu.Lock()
	defer f.netMu.Unlock()
	if v, ok = f.vsocks[id]; !ok {
		return nil, net.ErrClosed
	}
	if v == nil {
		path, err := firecracker.HostVsockUDSPath(f.jailStateDir, id)
		if err != nil {
			return nil, err
		}
		tr, mux, err := NewVsockHTTPTransport(path, firecracker.VsockMinGuestCID)
		if err != nil {
			return nil, err
		}
		v = &fcGuestVsock{tr, mux}
		f.vsocks[id] = v
	}
	return v.tr, nil
}

func (f *Firecracker) EvictVsock(id string) {
	f.netMu.Lock()
	v := f.vsocks[id]
	if v != nil {
		f.vsocks[id] = nil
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
		id, vsock := strings.CutSuffix(address, ".vsock:49983")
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

// Shared directories use guest-initiated streams on both NIC and no-NIC
// guests. Never register one in f.vsocks: that map selects envd's transport.
var fcSharedFSManagers sync.Map // *Firecracker -> *sharedfs.Manager

// SetSharedFSManager transfers ownership to this engine. Install before
// admitting VMs; passing nil revokes all grants and detaches the manager.
func (f *Firecracker) SetSharedFSManager(m *sharedfs.Manager) error {
	var old any
	if m == nil {
		old, _ = fcSharedFSManagers.LoadAndDelete(f)
	} else {
		old, _ = fcSharedFSManagers.Swap(f, m)
	}
	if prev, ok := old.(*sharedfs.Manager); ok && prev != m {
		return prev.Close()
	}
	return nil
}

func (f *Firecracker) SharedFSUDSPath(vmID string) (string, error) {
	return firecracker.HostSharedFSUDSPath(f.jailStateDir, vmID)
}

// vmCtx must outlive provisioning. Either cancellation or stopSharedFSForVM
// closes every connection and releases the port-suffixed socket.
func (f *Firecracker) startSharedFSForVM(vmCtx context.Context, vmID string, specs []firecracker.SharedDirMountSpec) error {
	if len(specs) == 0 {
		return nil
	}
	v, ok := fcSharedFSManagers.Load(f)
	if !ok {
		return sharedfs.ErrDisabled
	}
	path, err := f.SharedFSUDSPath(vmID)
	if err != nil {
		return err
	}
	_, err = v.(*sharedfs.Manager).ServeSandbox(vmCtx, vmID, path, specs)
	return err
}

func (f *Firecracker) stopSharedFSForVM(vmID string) error {
	if v, ok := fcSharedFSManagers.Load(f); ok {
		return v.(*sharedfs.Manager).StopSandbox(vmID)
	}
	return nil
}
