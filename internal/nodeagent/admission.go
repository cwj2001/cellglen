package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

// Rebuilt only at startup/import; ordinary admission never enumerates guests.
func (a *Agent) loadAdmission(ctx context.Context) error {
	markers, err := a.loadCustodyMarkers()
	if err != nil {
		return err
	}
	rows, err := a.journal.db.Query(`SELECT b.id,b.kind,b.payload,COALESCE(d.expires,0),c.key IS NOT NULL
		FROM bindings b LEFT JOIN deadlines d ON d.id=b.id LEFT JOIN authority c ON c.key=?||b.id
		WHERE b.phase NOT IN ('removed','cancelled') ORDER BY b.id`, custodyUnknownKey)
	if err != nil {
		return err
	}
	a.instanceCount = 0
	a.snapshotCount = 0
	a.reservedPorts = make(map[string][]core.PortMapping)
	a.reservedSnapshots = make(map[string]bool)
	a.ambiguousAdmissions = make(map[string]bool)
	expected := make(map[string][]core.PortMapping)
	var fences, unsettled []string
	for rows.Next() {
		var id, kind string
		var raw []byte
		var deadline int64
		var fenced bool
		if err = rows.Scan(&id, &kind, &raw, &deadline, &fenced); err != nil {
			break
		}
		if kind == "instance" {
			var value instanceDTO
			if json.Unmarshal(raw, &value) != nil || value.ID != id || !a.validAllocatedPorts(value.Ports) {
				err = errors.New("invalid durable complete port allocation")
				break
			}
			if core.IsDirectPortMappings(value.Ports) {
				// Direct bindings own only their declaration. Any SQL port row
				// for one is rejected as an orphan below.
				a.reservedPorts[id] = value.Ports
			} else {
				expected[id] = value.Ports
			}
			// Independent evidence still owns the fence when the journal
			// is unable to project it. Do not schedule expiry in that case.
			if marked := markers[id]; marked || fenced || a.resources.NativeCustodyUnknown(id) {
				if !marked {
					fences = append(fences, id)
				}
				if marked || !fenced {
					unsettled = append(unsettled, id)
				}
			} else if deadline != 0 {
				a.scheduleExpiry(id, time.Unix(0, deadline))
			}
			a.instanceCount++
		} else if kind == "snapshot" {
			a.snapshotCount++
			a.reservedSnapshots[id] = true
		} else {
			err = errors.New("invalid binding kind")
			break
		}
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return err
	}
	// Install fences only after closing the writer cursor: fenceCustody takes mu.
	for _, id := range fences {
		a.fenceCustody(id)
	}
	for _, id := range unsettled {
		marked := markers[id]
		err := a.persistUnknownCustody(ctx, id)
		if err != nil && !marked {
			marked = a.recordUnknownCustody(id)
		}
		a.finishCustodyPersist(id, marked, err)
	}
	rows, err = a.journal.db.Query("SELECT id,guest_port,host_port FROM binding_ports ORDER BY id,guest_port")
	if err != nil {
		return err
	}
	used := make(map[int]bool)
	for rows.Next() {
		var id string
		var mapping core.PortMapping
		if err = rows.Scan(&id, &mapping.GuestPort, &mapping.HostPort); err != nil {
			break
		}
		if _, exists := expected[id]; !exists || used[mapping.HostPort] {
			err = errors.New("orphan or duplicate port allocation")
			break
		}
		used[mapping.HostPort] = true
		a.reservedPorts[id] = append(a.reservedPorts[id], mapping)
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return err
	}
	for id, ports := range expected {
		if !slices.Equal(ports, a.reservedPorts[id]) {
			return errors.New("port allocation differs from accepted binding")
		}
	}
	a.freePorts = make([]int, 0, a.cfg.PortMax-a.cfg.PortMin+1)
	for port := a.cfg.PortMin; port <= a.cfg.PortMax; port++ {
		if !used[port] {
			a.freePorts = append(a.freePorts, port)
		}
	}
	a.publishPlacementGateLocked()
	return nil
}

func (a *Agent) canAllocatePortsLocked(count int) bool {
	return a.directPeer != nil || len(a.freePorts) >= count
}

func (a *Agent) releaseAdmission(id, kind string) {
	if kind == "instance" {
		a.expiryWheel.Cancel(id)
		a.forgetActivity(id)
		a.guestTransport.Evict(id)
		a.retireEgressAuditBindingLocked(id)
		if ports, ok := a.reservedPorts[id]; ok {
			delete(a.reservedPorts, id)
			a.instanceCount--
			for _, mapping := range ports {
				if mapping.HostPort > 0 {
					a.freePorts = append(a.freePorts, mapping.HostPort)
				}
			}
			a.publishPlacementGateLocked()
		}
	} else if a.reservedSnapshots[id] {
		delete(a.reservedSnapshots, id)
		a.snapshotCount--
	}
	delete(a.ambiguousAdmissions, id)
}
