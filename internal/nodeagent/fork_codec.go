package nodeagent

import (
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"slices"
)

// Forks capture declarations, not reusable host allocations. Source metadata is
// kept separate from the ordinary live-instance validation path.
type forkDTO struct {
	instanceDTO
	GuestPorts []int
}

func forkWire(source core.Instance, guests []int) forkDTO {
	source.Ports = nil
	return forkDTO{instanceDTO: instanceWire(source), GuestPorts: append([]int(nil), guests...)}
}
func (f forkDTO) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Format     int         `json:"format"`
		Source     instanceDTO `json:"source"`
		GuestPorts []int       `json:"guestPorts"`
	}{3, f.instanceDTO, f.GuestPorts})
}
func (f *forkDTO) UnmarshalJSON(data []byte) error {
	_, err := persistedFormat(data)
	if err != nil {
		return err
	}
	var value struct {
		Format     int         `json:"format"`
		Source     instanceDTO `json:"source"`
		GuestPorts []int       `json:"guestPorts"`
	}
	if strictPersisted(data, &value, "source") != nil || len(value.Source.Ports) != 0 || !core.ValidGuestPorts(value.GuestPorts) {
		return errors.New("invalid private fork")
	}
	*f = forkDTO{instanceDTO: value.Source, GuestPorts: value.GuestPorts}
	return nil
}
func checkpointGuestPorts(version int, guests []int) []int {
	if version == 0 {
		return []int{core.EnvdPort}
	}
	return append([]int(nil), guests...)
}
func (a *Agent) allowsGuestPorts(guests []int) bool {
	if !core.ValidGuestPorts(guests) {
		return false
	}
	// A policy change must not invalidate durable artifacts or prevent their
	// retirement. Direct restores check the live ceiling at reservation time.
	if a.directPeer != nil {
		return true
	}
	for _, guest := range guests {
		if guest == core.EnvdPort {
			continue
		}
		if _, found := slices.BinarySearch(a.cfg.HTTPPorts, guest); !found {
			return false
		}
	}
	return true
}
func (a *Agent) validAllocatedPorts(ports []core.PortMapping) bool {
	if core.ValidateGuestPortMappings(ports) != nil {
		return false
	}
	direct := core.IsDirectPortMappings(ports)
	if direct && a.directPeer == nil {
		return false
	}
	for _, mapping := range ports {
		if !direct && (mapping.HostPort < a.cfg.PortMin || mapping.HostPort > a.cfg.PortMax) {
			return false
		}
		if a.directPeer == nil && mapping.GuestPort != core.EnvdPort {
			if _, found := slices.BinarySearch(a.cfg.HTTPPorts, mapping.GuestPort); !found {
				return false
			}
		}
	}
	return true
}

func (a *Agent) validCapturedFork(snapshot core.Snapshot, fork forkDTO) bool {
	if !a.allowsGuestPorts(fork.GuestPorts) {
		return false
	}
	if imported, _, err := a.checkpointImport(snapshot.ID); err == nil {
		return fork.QoS == nil && imported.Spec.Placement().Equal(fork.Placement) && checkpointSpecMatchesSnapshot(imported.Spec, snapshot) && slices.Equal(fork.GuestPorts, checkpointGuestPorts(imported.Spec.Version, imported.Spec.GuestPorts))
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false
	}
	if captured, err := a.capturedCheckpoint(snapshot.ID); err == nil {
		return captured.Spec.Placement().Equal(fork.Placement) && checkpointSpecMatchesSnapshot(captured.Spec, snapshot) && slices.Equal(fork.GuestPorts, checkpointGuestPorts(captured.Spec.Version, captured.Spec.GuestPorts))
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false
	}
	return true
}
