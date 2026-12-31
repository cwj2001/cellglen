package nodeagent

import (
	"testing"

	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestPlacementProjectsForegroundWithoutOverlappingStandbyFill(t *testing.T) {
	obs := worker.PlacementCapacityObservation{
		Capacity: diagnostics.Capacity{
			AvailableMemoryBytes: 120, PendingMemoryBytes: 50, CommittedMemoryBytes: 70,
			Disk: &diagnostics.DiskCapacity{
				AvailableBytes: 300, PendingBytes: 90, CommittedBytes: 100,
				AvailableInodes: 15, PendingInodes: 7, CommittedInodes: 9,
			},
		},
		StandbyFillPendingMemoryBytes: 30,
		StandbyFillPendingDiskBytes:   40,
		StandbyFillPendingDiskInodes:  4,
	}
	q := queuedResources{
		queued: 1, queuedMemoryBytes: 10, queuedDiskBytes: 10, queuedInodes: 1,
		startingMemoryBytes: 45, startingDiskBytes: 80, startingInodes: 5,
	}
	q.project(&obs)

	// Keep both the charged fill and foreground claims, then debit only the
	// rest of agent-scheduled starts plus the work still in the agent queue.
	c := obs.Capacity
	if c.AvailableMemoryBytes != 85 || c.PendingMemoryBytes != 85 || c.CommittedMemoryBytes != 105 {
		t.Fatalf("memory projection lost or double counted a reservation: %+v", c)
	}
	d := c.Disk
	if d.AvailableBytes != 260 || d.PendingBytes != 130 || d.CommittedBytes != 140 ||
		d.AvailableInodes != 12 || d.PendingInodes != 10 || d.CommittedInodes != 12 {
		t.Fatalf("disk projection lost or double counted a reservation: %+v", d)
	}
}
