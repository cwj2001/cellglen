package worker

import (
	"errors"
	"reflect"
	"time"
)

// CPUQuotaObservation contains cumulative OS-shaped counters for one finite CPU
// quota. ID is a stable counter-domain label, not a filesystem path or authority.
type CPUQuotaObservation struct {
	ID                 string
	QuotaMicroseconds  uint64
	PeriodMicroseconds uint64
	UsageMicroseconds  uint64
}

// MemoryLimitObservation describes one finite ancestor memory limit.
type MemoryLimitObservation struct {
	ID           string
	LimitBytes   int64
	CurrentBytes int64
}

// DiskObservation contains trusted raw backing-filesystem byte and inode
// measurements for deterministic disk-quota testing and observation sources.
type DiskObservation struct {
	TotalBytes       int64
	AvailableBytes   int64
	TotalInodes      int64
	FreeInodes       int64
	SameFS           bool
	StateTotalBytes  int64
	StateAvailBytes  int64
	StateTotalInodes int64
	StateFreeInodes  int64
}

// ResourceObservation contains trusted in-process raw measurements, not an
// admission verdict or proof of native runtime qualification. CPUCount is the
// physical CPU count and BusyTicks is cumulative USER_HZ=100 busy time.
// CPUTime is the counter clock; it does not control sample publication freshness.
type ResourceObservation struct {
	CPUTime              time.Time
	CPUCount             int
	BusyTicks            uint64
	CPUQuotas            []CPUQuotaObservation
	MemoryAvailableBytes int64
	MemoryTotalBytes     int64
	MemoryLimits         []MemoryLimitObservation
	Disk                 *DiskObservation
}

// ResourceObservationSource supplies raw model or OS measurements. Returned
// slices must not be mutated concurrently with Observe or its caller consuming
// the result; retained counter snapshots are owned by the resource authority.
// Native process identity, scope and starting-run counters are never supplied here.
type ResourceObservationSource interface {
	Observe(time.Time) (ResourceObservation, error)
}

// NewNodeResourcesWithObservationSource uses trusted raw measurements while
// retaining the same real Linux prerequisites, process validator and durable
// authority as NewNodeResources. Deployed construction remains hardwired to
// NewNodeResources; this constructor adds no config or environment selector.
func NewNodeResourcesWithObservationSource(c NodeResourceConfig, source ResourceObservationSource) (*NodeResources, error) {
	if source == nil {
		return nil, errors.New("resource observation source is required")
	}
	// A typed nil is not a usable source either. Sources may be implemented by
	// any named nil-capable Go type, not only pointers.
	value := reflect.ValueOf(source)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if value.IsNil() {
			return nil, errors.New("resource observation source is required")
		}
	}
	linux, err := newLinuxResourceReader()
	if err != nil {
		return nil, err
	}
	return openNodeResources(c, &observationResourceReader{linux: linux, source: source}, 100*time.Millisecond)
}

type observationResourceReader struct {
	linux    *linuxResourceReader
	source   ResourceObservationSource
	previous *linuxSnapshot
	cpuCount int
	quotas   []CPUQuotaObservation
	capacity int64
	disk     *diskDomainMonitor
}

func (r *observationResourceReader) configureDiskMonitor(m *diskDomainMonitor) {
	r.disk = m
}

func (r *observationResourceReader) configureStateDir(path string) error {
	return r.linux.configureStateDir(path)
}

func (r *observationResourceReader) closeStateDir() error {
	return r.linux.closeStateDir()
}

func (r *observationResourceReader) validate(id RunIdentity, executable string) (executableIdentity, error) {
	return r.linux.validate(id, executable)
}

func (r *observationResourceReader) sample(now time.Time, runs map[string]*startingRun) resourceFrame {
	// Publication freshness is always the sampler's clock, never CPUTime.
	frame := resourceFrame{at: now, capacity: r.capacity}
	invalid := func(reason string) resourceFrame {
		frame.err = errors.New(reason)
		// Missing counters suspend admission, not the existing FIFO. Retain
		// only the last measured demand ceiling, never CPU delta state.
		frame.capacity = r.capacity
		r.previous = nil
		r.cpuCount = 0
		r.quotas = nil
		return frame
	}
	if err := r.linux.sampleStateDir(&frame); err != nil {
		return invalid(err.Error())
	}
	if err := r.linux.validateSelfScope(); err != nil {
		return invalid(err.Error())
	}
	observation, err := r.source.Observe(now)
	if err != nil {
		// Never publish provider error text: it may contain private paths/data.
		return invalid("resource observation source unavailable")
	}
	if observation.CPUTime.IsZero() || observation.CPUCount <= 0 || uint64(observation.CPUCount) > ((1<<63)-1)/1000 {
		return invalid("invalid resource observation CPU clock/count")
	}
	if observation.MemoryTotalBytes <= 0 || observation.MemoryAvailableBytes < 0 || observation.MemoryAvailableBytes > observation.MemoryTotalBytes {
		return invalid("invalid resource observation memory counters")
	}
	frame.memory = observation.MemoryAvailableBytes
	frame.memoryTotal = observation.MemoryTotalBytes
	memoryIDs := make(map[string]struct{}, len(observation.MemoryLimits))
	for _, limit := range observation.MemoryLimits {
		if _, duplicate := memoryIDs[limit.ID]; duplicate || limit.ID == "" || limit.LimitBytes <= 0 || limit.CurrentBytes < 0 {
			return invalid("invalid resource observation memory limit")
		}
		memoryIDs[limit.ID] = struct{}{}
		// Current may legitimately exceed a newly lowered limit; subtraction
		// itself is bounded because both operands are nonnegative int64s.
		frame.memory = min(frame.memory, limit.LimitBytes-limit.CurrentBytes)
		frame.memoryTotal = min(frame.memoryTotal, limit.LimitBytes)
	}
	if frame.memory < 0 {
		// No memory can be admitted in an over-limit domain. Refuse before
		// reserve/pending arithmetic could underflow on extreme raw counters.
		frame.memory = 0
		return invalid("resource observation memory limit exceeded")
	}
	if observation.Disk != nil {
		d := observation.Disk
		if d.TotalBytes <= 0 || d.AvailableBytes < 0 || d.AvailableBytes > d.TotalBytes ||
			d.TotalInodes <= 0 || d.FreeInodes < 0 || d.FreeInodes > d.TotalInodes {
			return invalid("invalid resource observation disk counters")
		}
		if !d.SameFS && (d.StateTotalBytes <= 0 || d.StateAvailBytes < 0 || d.StateAvailBytes > d.StateTotalBytes ||
			d.StateTotalInodes <= 0 || d.StateFreeInodes < 0 || d.StateFreeInodes > d.StateTotalInodes) {
			return invalid("invalid resource observation state disk counters")
		}
		frame.disk = diskFrame{
			observed:         true,
			totalBytes:       d.TotalBytes,
			availBytes:       d.AvailableBytes,
			totalInodes:      d.TotalInodes,
			freeInodes:       d.FreeInodes,
			sameFS:           d.SameFS,
			stateTotalBytes:  d.StateTotalBytes,
			stateAvailBytes:  d.StateAvailBytes,
			stateTotalInodes: d.StateTotalInodes,
			stateFreeInodes:  d.StateFreeInodes,
		}
	} else if r.disk != nil {
		df, err := r.disk.sample()
		if err != nil {
			return invalid(err.Error())
		}
		frame.disk = df
	}
	physicalCapacity := int64(observation.CPUCount) * 1000
	frame.capacity = physicalCapacity
	domains := make([]cpuDomain, len(observation.CPUQuotas))
	quotaIDs := make(map[string]struct{}, len(observation.CPUQuotas))
	for i, quota := range observation.CPUQuotas {
		if _, duplicate := quotaIDs[quota.ID]; duplicate || quota.ID == "" || quota.QuotaMicroseconds == 0 || quota.PeriodMicroseconds == 0 || quota.QuotaMicroseconds > ((1<<63)-1)/1000 {
			return invalid("invalid resource observation CPU quota")
		}
		quotaIDs[quota.ID] = struct{}{}
		capacity := int64(quota.QuotaMicroseconds * 1000 / quota.PeriodMicroseconds)
		if capacity == 0 {
			return invalid("invalid resource observation CPU quota")
		}
		domains[i] = cpuDomain{path: quota.ID, quota: capacity, usage: quota.UsageMicroseconds}
		frame.capacity = min(frame.capacity, capacity)
	}
	if r.previous != nil {
		if observation.CPUCount != r.cpuCount || len(observation.CPUQuotas) != len(r.quotas) {
			return invalid("resource observation CPU domains changed")
		}
		for i, quota := range observation.CPUQuotas {
			old := r.quotas[i]
			// Compare original ratios as well as the derived milliCPU value;
			// rounding must not hide a changed counter domain.
			if quota.ID != old.ID || quota.QuotaMicroseconds != old.QuotaMicroseconds || quota.PeriodMicroseconds != old.PeriodMicroseconds {
				return invalid("resource observation CPU domains changed")
			}
		}
	}
	current := &linuxSnapshot{
		at: observation.CPUTime, busy: observation.BusyTicks, domains: domains,
		runs: r.linux.readStartingCounters(&frame, runs),
	}
	previous := r.previous
	frame = cpuHeadroom(frame, current, previous, physicalCapacity)
	if frame.err != nil && previous != nil {
		return invalid(frame.err.Error())
	}
	// The first incomplete frame establishes only a baseline, never admission.
	// Copy retained raw domain metadata; the provider owns its returned arrays.
	r.previous = current
	r.cpuCount = observation.CPUCount
	r.capacity = frame.capacity
	r.quotas = append(r.quotas[:0], observation.CPUQuotas...)
	return frame
}
