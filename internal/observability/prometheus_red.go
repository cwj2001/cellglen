// Package observability records and exports sandbox metrics.
package observability

import (
	"bytes"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Operation identifies a measured sandbox operation.
type Operation string

const (
	// OpCreate tracks sandbox creation.
	OpCreate Operation = "create"
	// OpRestore tracks sandbox restoration.
	OpRestore Operation = "restore"
	// OpHibernate tracks sandbox hibernation.
	OpHibernate Operation = "hibernate"
	// OpDelete tracks sandbox deletion.
	OpDelete Operation = "delete"
	// OpExec tracks command execution.
	OpExec Operation = "exec"
	// OpGatewayProxy tracks requests proxied by the gateway.
	OpGatewayProxy Operation = "gateway_proxy"
)

// RejectionReason is a fixed admission rejection label.
type RejectionReason string

const (
	// RejectCapacity denotes insufficient capacity.
	RejectCapacity RejectionReason = "capacity"
	// RejectMemoryWatermark denotes a memory watermark rejection.
	RejectMemoryWatermark RejectionReason = "memory_watermark"
	// RejectWriteGuard denotes a write guard rejection.
	RejectWriteGuard RejectionReason = "write_guard"
	// RejectLabelMismatch denotes a label mismatch.
	RejectLabelMismatch RejectionReason = "label_mismatch"
	// RejectTaintMismatch denotes a taint mismatch.
	RejectTaintMismatch RejectionReason = "taint_mismatch"
	// RejectConflict409 denotes an HTTP conflict.
	RejectConflict409 RejectionReason = "conflict_409"
	// RejectOther covers all unrecognized reasons.
	RejectOther RejectionReason = "other"
)

var operations = [...]Operation{OpCreate, OpRestore, OpHibernate, OpDelete, OpExec, OpGatewayProxy}

var unexpectedExitReasons = [...]string{"oom_killed", "signaled", "exited", "process_missing"}

var rejectionReasons = [...]RejectionReason{
	RejectCapacity, RejectMemoryWatermark, RejectWriteGuard, RejectLabelMismatch,
	RejectTaintMismatch, RejectConflict409, RejectOther,
}

// NormalizeRejectionReason maps raw input to a fixed label, defaulting to RejectOther.
func NormalizeRejectionReason(raw string) RejectionReason {
	return rejectionReasons[rejectionIndex(raw)]
}

func rejectionIndex(raw string) int {
	const other = len(rejectionReasons) - 1
	raw = strings.Trim(raw, " \t\n\v\f\r")
	var buf [len(RejectMemoryWatermark)]byte // Longest canonical reason.
	if len(raw) > len(buf) {
		return other
	}
	for i := range len(raw) {
		c := raw[i]
		switch {
		case 'A' <= c && c <= 'Z':
			c += 'a' - 'A'
		case c == '-' || c == ' ':
			c = '_'
		}
		buf[i] = c
	}
	reason := RejectionReason(buf[:len(raw)])
	if reason == "409" || reason == "conflict" {
		reason = RejectConflict409
	}
	if i := slices.Index(rejectionReasons[:other], reason); i >= 0 {
		return i
	}
	return other
}

var latencyBuckets = [...]float64{
	0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60,
}

var bucketLabels = func() (labels [len(latencyBuckets) + 1]string) {
	for i, bound := range latencyBuckets {
		labels[i] = formatFloat(bound)
	}
	labels[len(latencyBuckets)] = "+Inf"
	return labels
}()

type operationMetrics struct {
	buckets  [len(bucketLabels)]atomic.Uint64 // Non-cumulative, including overflow.
	sumNanos atomic.Uint64
	errors   atomic.Uint64
}

// REDMetrics records sandbox rates, errors, durations and resource metrics.
// Its zero value is ready for concurrent use. Do not copy it after first use.
type REDMetrics struct {
	ops             [len(operations)]operationMetrics
	rejections      [len(rejectionReasons)]atomic.Uint64
	unexpectedExits [len(unexpectedExitReasons)]atomic.Uint64

	eventSink        atomic.Pointer[AsyncEventSink]
	cacheHitRatio    atomic.Uint64
	reclaimedBytes   atomic.Uint64
	pressureBackoffs atomic.Uint64
	tieredDemotions  atomic.Uint64
	psiMemoryAvg10   atomic.Uint64
	certNotAfter     atomic.Pointer[time.Time] // nil distinguishes unset from the epoch.
	now              func() time.Time
}

// SetEventSink exposes live queue and outbox metrics without taking ownership.
func (m *REDMetrics) SetEventSink(sink *AsyncEventSink) {
	m.eventSink.Store(sink)
}

// ObserveOperation records a duration and outcome, ignoring unknown operations.
func (m *REDMetrics) ObserveOperation(op Operation, d time.Duration, ok bool) {
	i := slices.Index(operations[:], op)
	if i < 0 {
		return
	}
	d = max(d, 0)
	slot, _ := slices.BinarySearch(latencyBuckets[:], d.Seconds())
	o := &m.ops[i]
	o.buckets[slot].Add(1)
	o.sumNanos.Add(uint64(d))
	if !ok {
		o.errors.Add(1)
	}
}

// IncRejection counts an admission rejection under its normalized reason.
func (m *REDMetrics) IncRejection(reason string) {
	m.rejections[rejectionIndex(reason)].Add(1)
}

// IncUnexpectedExit counts committed unexpected removals only. Never turn a
// caller-provided string into a new Prometheus label.
func (m *REDMetrics) IncUnexpectedExit(reason string) {
	if i := slices.Index(unexpectedExitReasons[:], reason); i >= 0 {
		m.unexpectedExits[i].Add(1)
	}
}

func storeClamped(dst *atomic.Uint64, v, limit float64) {
	if !math.IsNaN(v) {
		dst.Store(math.Float64bits(min(max(v, 0), limit)))
	}
}

// SetSharedChunkCacheHitRatio records a hit ratio in [0, 1], ignoring NaN.
func (m *REDMetrics) SetSharedChunkCacheHitRatio(v float64) {
	storeClamped(&m.cacheHitRatio, v, 1)
}

// SetBalloonReclaimedBytes records the current bytes reclaimed by ballooning.
func (m *REDMetrics) SetBalloonReclaimedBytes(v uint64) {
	m.reclaimedBytes.Store(v)
}

// AddBalloonPressureBackoffs counts additional balloon pressure backoffs.
func (m *REDMetrics) AddBalloonPressureBackoffs(n uint64) {
	m.pressureBackoffs.Add(n)
}

// AddTieredDemotions counts additional tiered demotions.
func (m *REDMetrics) AddTieredDemotions(n uint64) {
	m.tieredDemotions.Add(n)
}

// SetPSIMemoryAvg10 records PSI memory some avg10 in [0, 100] percent, ignoring NaN.
func (m *REDMetrics) SetPSIMemoryAvg10(v float64) {
	storeClamped(&m.psiMemoryAvg10, v, 100)
}

// SetCertNotAfter records the TLS certificate expiry or clears it for a zero time.
func (m *REDMetrics) SetCertNotAfter(t time.Time) {
	if t.IsZero() {
		m.certNotAfter.Store(nil)
		return
	}
	m.certNotAfter.Store(&t)
}

func formatFloat(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// WritePrometheus emits a Prometheus text format 0.0.4 scrape in one write.
func (m *REDMetrics) WritePrometheus(w io.Writer) error {
	var b bytes.Buffer
	b.Grow(12 << 10) // Space for the fixed series with small counter values.
	write := func(parts ...string) {
		for _, part := range parts {
			b.WriteString(part)
		}
	}
	family := func(name, kind, help string) {
		write("# HELP ", name, " ", help, "\n# TYPE ", name, " ", kind, "\n")
	}
	writeUint := func(v uint64) {
		b.Write(strconv.AppendUint(b.AvailableBuffer(), v, 10))
		b.WriteByte('\n')
	}

	const duration = "sandbox_operation_duration_seconds"
	family(duration, "histogram", "Sandbox operation duration in seconds.")
	for i, op := range operations {
		o := &m.ops[i]
		var count uint64
		// Read each slot once so +Inf and _count agree even during updates.
		for j, le := range bucketLabels {
			count += o.buckets[j].Load()
			write(duration+`_bucket{operation="`, string(op), `",le="`, le, `"} `)
			writeUint(count)
		}
		write(duration+`_sum{operation="`, string(op), `"} `, formatFloat(float64(o.sumNanos.Load())/1e9), "\n")
		write(duration+`_count{operation="`, string(op), `"} `)
		writeUint(count)
	}

	const failures = "sandbox_operation_errors_total"
	family(failures, "counter", "Failed sandbox operations.")
	for i, op := range operations {
		write(failures+`{operation="`, string(op), `"} `)
		writeUint(m.ops[i].errors.Load())
	}

	const rejections = "sandbox_admission_rejections_total"
	family(rejections, "counter", "Sandbox admission rejections.")
	for i, reason := range rejectionReasons {
		write(rejections+`{reason="`, string(reason), `"} `)
		writeUint(m.rejections[i].Load())
	}

	const exits = "cellglen_sandbox_unexpected_exits_total"
	family(exits, "counter", "Sandboxes removed after unexpected exits.")
	for i, reason := range unexpectedExitReasons {
		write(exits+`{reason="`, reason, `"} `)
		writeUint(m.unexpectedExits[i].Load())
	}

	scalar := func(name, kind, help, value string) {
		family(name, kind, help)
		write(name, " ", value, "\n")
	}
	if sink := m.eventSink.Load(); sink != nil {
		scalar("cellglen_event_sink_dropped_total", "counter", "Runtime events rejected by the asynchronous event sink.", strconv.FormatUint(sink.DroppedCount(), 10))
		if b := sink.outbox; b != nil {
			scalar("cellglen_event_outbox_depth", "gauge", "Runtime events pending delivery in the durable outbox.", strconv.FormatInt(b.depth.Load(), 10))
			scalar("cellglen_event_outbox_evicted_total", "counter", "Runtime events evicted to keep the durable outbox bounded.", strconv.FormatUint(b.evicted.Load(), 10))
		}
	}
	scalar("sandbox_shared_chunk_cache_hit_ratio", "gauge", "Fraction of shared chunk cache lookups that hit.", formatFloat(math.Float64frombits(m.cacheHitRatio.Load())))
	scalar("sandbox_balloon_reclaimed_bytes", "gauge", "Bytes currently reclaimed by ballooning.", strconv.FormatUint(m.reclaimedBytes.Load(), 10))
	scalar("sandbox_balloon_pressure_backoffs_total", "counter", "Balloon pressure backoffs.", strconv.FormatUint(m.pressureBackoffs.Load(), 10))
	scalar("sandbox_tiered_demotions_total", "counter", "Tiered demotions.", strconv.FormatUint(m.tieredDemotions.Load(), 10))
	scalar("sandbox_psi_memory_some_avg10", "gauge", "Memory PSI some average over 10 seconds, in percent.", formatFloat(math.Float64frombits(m.psiMemoryAvg10.Load())))
	if end := m.certNotAfter.Load(); end != nil {
		clock := m.now
		if clock == nil {
			clock = time.Now
		}
		now := clock()
		// A year-9999 expiry exceeds both UnixNano and time.Duration ranges.
		remaining := float64(end.Unix()-now.Unix()) + float64(end.Nanosecond()-now.Nanosecond())/1e9
		scalar("sandbox_tls_cert_expiry_seconds", "gauge", "Seconds until the TLS certificate expires.", formatFloat(remaining))
	}

	_, err := w.Write(b.Bytes())
	return err
}
