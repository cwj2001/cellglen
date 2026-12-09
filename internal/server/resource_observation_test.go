package server

import (
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/worker"
)

// HTTP state adapters model VMs rather than running them. Supply OS-shaped
// numeric observations to production resource calculation, not accepting flags.
// This does not establish host/native physical admission qualification.
type controllerResourceObservations struct {
	mu      sync.Mutex
	cpuTime time.Time
	quotas  [1]worker.CPUQuotaObservation
}

func newControllerResourceObservations() *controllerResourceObservations {
	return &controllerResourceObservations{
		cpuTime: time.Unix(1, 0),
		quotas: [1]worker.CPUQuotaObservation{{
			ID: "controller-fixture-assigned", QuotaMicroseconds: 400000, PeriodMicroseconds: 100000,
		}},
	}
}

func (r *controllerResourceObservations) Observe(time.Time) (worker.ResourceObservation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cpuTime = r.cpuTime.Add(100 * time.Millisecond)
	return worker.ResourceObservation{
		CPUTime: r.cpuTime, CPUCount: 8, BusyTicks: 0, CPUQuotas: r.quotas[:],
		MemoryAvailableBytes: 16 << 30, MemoryTotalBytes: 32 << 30,
	}, nil
}
