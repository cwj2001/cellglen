package observability

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	sandboxMetricsDefaultQueueSize        = 4096
	sandboxMetricsDefaultMaxBytes   int64 = 16 << 20
	sandboxMetricsDefaultMaxBackups       = 3
	sandboxMetricsDefaultInterval         = 15
	sandboxMetricsMaxRetention      int64 = 64 << 20
	sandboxMetricsMaxIDBytes              = 256
	sandboxMetricsMaxTemplates            = 64
)

// SandboxMetricsConfig enables host-only sampling from original runtimeCPU cgroups.
// Omitting JSONLPath records only node/template aggregates, without per-sandbox output.
type SandboxMetricsConfig struct {
	Enabled         bool   `json:"enabled"`
	JSONLPath       string `json:"jsonlPath,omitempty"`
	QueueSize       int    `json:"queueSize,omitempty"`
	MaxBytes        int64  `json:"maxBytes,omitempty"`
	MaxBackups      int    `json:"maxBackups,omitempty"`
	IntervalSeconds int    `json:"intervalSeconds,omitempty"`
}

// UnmarshalJSON rejects unknown, aliased, duplicate and null fields and
// distinguishes omitted retention limits (defaults) from explicit zero.
func (c *SandboxMetricsConfig) UnmarshalJSON(data []byte) error {
	next := *c
	var maxBytes *int64
	var maxBackups *int
	err := decodeTelemetryFields(data, errors.New("invalid sandboxMetrics configuration"), map[string]any{
		"enabled": &next.Enabled, "jsonlPath": &next.JSONLPath, "queueSize": &next.QueueSize,
		"maxBytes": &maxBytes, "maxBackups": &maxBackups, "intervalSeconds": &next.IntervalSeconds,
	})
	if err != nil {
		return err
	}
	if maxBytes != nil {
		if *maxBytes <= 0 {
			return errors.New("sandboxMetrics maxBytes must be positive")
		}
		next.MaxBytes = *maxBytes
	}
	if maxBackups != nil {
		if *maxBackups <= 0 {
			return errors.New("sandboxMetrics maxBackups must be positive")
		}
		next.MaxBackups = *maxBackups
	}
	if err := next.Validate(); err != nil {
		return err
	}
	*c = next
	return nil
}

// Validate checks explicit bounds even when sampling is disabled. Zero selects a default.
func (c *SandboxMetricsConfig) Validate() error {
	if c == nil {
		return nil
	}
	if c.JSONLPath != "" && (!filepath.IsAbs(c.JSONLPath) || filepath.Clean(c.JSONLPath) != c.JSONLPath || filepath.Dir(c.JSONLPath) == c.JSONLPath || strings.ContainsRune(c.JSONLPath, 0)) {
		return errors.New("sandboxMetrics jsonlPath must be a canonical absolute file path")
	}
	if c.QueueSize < 0 || c.QueueSize > 65536 {
		return errors.New("sandboxMetrics queueSize must be within 1..65536 (zero selects default)")
	}
	if c.IntervalSeconds < 0 || c.IntervalSeconds > 3600 {
		return errors.New("sandboxMetrics intervalSeconds must be within 1..3600 (zero selects default)")
	}
	if c.MaxBytes < 0 || c.MaxBackups < 0 || c.MaxBackups > 63 {
		return errors.New("sandboxMetrics retention requires positive maxBytes and 1..63 maxBackups (zero selects default)")
	}
	maxBytes, maxBackups := c.retention()
	if int64(maxBackups)+1 > sandboxMetricsMaxRetention/maxBytes {
		return errors.New("sandboxMetrics total JSONL retention must not exceed 64 MiB")
	}
	return nil
}

func (c SandboxMetricsConfig) retention() (int64, int) {
	b, n := c.MaxBytes, c.MaxBackups
	if b == 0 {
		b = sandboxMetricsDefaultMaxBytes
	}
	if n == 0 {
		n = sandboxMetricsDefaultMaxBackups
	}
	return b, n
}

// SampleInterval returns the configured or default host sampling cadence.
func (c SandboxMetricsConfig) SampleInterval() time.Duration {
	seconds := c.IntervalSeconds
	if seconds == 0 {
		seconds = sandboxMetricsDefaultInterval
	}
	return time.Duration(seconds) * time.Second
}

// SandboxMetricsIO reports summed I/O over the block devices in the original cgroup.
type SandboxMetricsIO struct {
	ReadBytes  uint64 `json:"readBytes"`
	WriteBytes uint64 `json:"writeBytes"`
	ReadOps    uint64 `json:"readOps"`
	WriteOps   uint64 `json:"writeOps"`
}

// SandboxMetricsSample contains only host-derived resource usage and identities.
// Optional files and deltas are absent when their source or baseline is unavailable.
type SandboxMetricsSample struct {
	Time               time.Time         `json:"time"`
	SandboxID          string            `json:"sandboxId"`
	TemplateID         string            `json:"templateId"`
	NodeID             string            `json:"nodeId"`
	CPUUsageUS         uint64            `json:"cpuUsageUS"`
	CPUUsageDeltaUS    uint64            `json:"-"` // Contribution to the monotonic aggregate.
	CPUIntervalUsageUS *uint64           `json:"cpuUsageDeltaUS,omitempty"`
	CPUThrottledUS     uint64            `json:"cpuThrottledUS"`
	CPUThrottledRatio  *float64          `json:"cpuThrottledRatio,omitempty"`
	MemoryCurrentBytes *uint64           `json:"memoryCurrentBytes,omitempty"`
	MemoryPeakBytes    *uint64           `json:"memoryPeakBytes,omitempty"`
	PIDsCurrent        *uint64           `json:"pidsCurrent,omitempty"`
	IO                 *SandboxMetricsIO `json:"io,omitempty"`
	IODelta            *SandboxMetricsIO `json:"ioDelta,omitempty"`
}

// SandboxMetricsSink asynchronously streams samples, retaining only a bounded queue.
type SandboxMetricsSink struct {
	queue *batchQueue[SandboxMetricsSample]
	file  *sandboxMetricsJSONL
}

// OpenSandboxMetricsSink opens the configured private rotating JSONL sink, if enabled.
func OpenSandboxMetricsSink(c *SandboxMetricsConfig) (*SandboxMetricsSink, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c == nil || !c.Enabled || c.JSONLPath == "" {
		return nil, nil
	}
	maxBytes, maxBackups := c.retention()
	b, err := openSandboxMetricsJSONL(c.JSONLPath, maxBytes, maxBackups)
	if err != nil {
		return nil, fmt.Errorf("sandboxMetrics JSONL: %w", err)
	}
	return newSandboxMetricsSink(b, c.QueueSize), nil
}

func newSandboxMetricsSink(b *sandboxMetricsJSONL, queueSize int) *SandboxMetricsSink {
	if queueSize == 0 {
		queueSize = sandboxMetricsDefaultQueueSize
	}
	// JSONL commits one line at a time. Keeping one record per write makes
	// failures count exactly the lost record, not a partially written batch.
	return &SandboxMetricsSink{queue: newBatchQueue(queueSize, 1, 250*time.Millisecond, b.write, b.close), file: b}
}

// PrepareJSONLReload retains the already pinned output directory while
// preparing new queue and retention settings. Exactly one of commit or abort
// must be called, before closing either sink.
func (s *SandboxMetricsSink) PrepareJSONLReload(c *SandboxMetricsConfig) (next *SandboxMetricsSink, commit, abort func(), err error) {
	if err := c.Validate(); err != nil {
		return nil, nil, nil, err
	}
	maxBytes, maxBackups := c.retention()
	commit, abort, err = s.file.prepareReload(maxBytes, maxBackups)
	if err != nil {
		return nil, nil, nil, err
	}
	return newSandboxMetricsSink(s.file, c.QueueSize), commit, abort, nil
}

// Emit does not wait for the backend. Samples contain only fixed-size values and
// bounded IDs, and optional fields must not be mutated after emission.
func (s *SandboxMetricsSink) Emit(sample SandboxMetricsSample) bool {
	if s == nil {
		return false
	}
	if len(sample.SandboxID) > sandboxMetricsMaxIDBytes || len(sample.TemplateID) > sandboxMetricsMaxIDBytes || len(sample.NodeID) > sandboxMetricsMaxIDBytes {
		s.queue.dropped.Add(1)
		return false
	}
	return s.queue.offer(sample)
}

func (s *SandboxMetricsSink) DroppedCount() uint64 {
	if s == nil {
		return 0
	}
	return s.queue.DroppedCount()
}

func (s *SandboxMetricsSink) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	return s.queue.Close(ctx)
}

var sandboxMemoryBuckets = [...]float64{16 << 20, 32 << 20, 64 << 20, 128 << 20, 256 << 20, 512 << 20, 1 << 30, 2 << 30, 4 << 30, 8 << 30, 16 << 30, 32 << 30}
var sandboxThrottleBuckets = [...]float64{0, .01, .05, .10, .25, .50, .75, .90, 1}

type sandboxMetricHistogram struct {
	bins [len(sandboxMemoryBuckets) + 1]uint64
	sum  float64
}

func (h *sandboxMetricHistogram) observe(bounds []float64, v float64) {
	i, _ := slices.BinarySearch(bounds, v)
	h.bins[i]++
	h.sum += v
}

type sandboxMetricGroup struct {
	active, nextActive uint64
	cpuSeconds         float64
	memory, throttle   sandboxMetricHistogram
}

// SandboxMetrics aggregates host-side samples for a fixed node. Historical
// counters and histogram buckets are bounded to 64 templates plus one overflow
// group with an empty template_id. No sandbox identity is stored by the aggregate.
type SandboxMetrics struct {
	nodeID  string
	sink    *SandboxMetricsSink
	dropped atomic.Uint64
	mu      sync.Mutex
	groups  map[string]*sandboxMetricGroup
}

func NewSandboxMetrics(nodeID string, sink *SandboxMetricsSink) *SandboxMetrics {
	return &SandboxMetrics{nodeID: nodeID, sink: sink, groups: make(map[string]*sandboxMetricGroup)}
}

// Observe adds one live sample in the current sweep. The optional sink sees
// the original sandbox/template IDs; grouping never uses SandboxID.
func (m *SandboxMetrics) Observe(s SandboxMetricsSample) {
	m.mu.Lock()
	groupID := s.TemplateID
	templates := len(m.groups)
	if m.groups[""] != nil {
		templates--
	}
	if len(groupID) > sandboxMetricsMaxIDBytes || templates >= sandboxMetricsMaxTemplates && m.groups[groupID] == nil {
		groupID = ""
	}
	g := m.groups[groupID]
	if g == nil {
		g = &sandboxMetricGroup{}
		m.groups[groupID] = g
	}
	g.nextActive++
	g.cpuSeconds += float64(s.CPUUsageDeltaUS) / 1e6
	if s.MemoryCurrentBytes != nil {
		g.memory.observe(sandboxMemoryBuckets[:], float64(*s.MemoryCurrentBytes))
	}
	if s.CPUThrottledRatio != nil {
		g.throttle.observe(sandboxThrottleBuckets[:], *s.CPUThrottledRatio)
	}
	m.mu.Unlock()
	if m.sink != nil {
		s.NodeID = m.nodeID
		m.sink.Emit(s)
	}
}

// FinishSweep publishes the active counts, clearing groups not seen this time.
// A failed scan keeps the previous complete gauge and drops its partial counts.
func (m *SandboxMetrics) FinishSweep(complete bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, g := range m.groups {
		if complete {
			g.active = g.nextActive
		}
		g.nextActive = 0
	}
}

// Drop records a sample or sweep lost before it could be queued or aggregated.
func (m *SandboxMetrics) Drop() { m.dropped.Add(1) }

// WritePrometheus renders a scrape without waiting for the collector or sink I/O.
func (m *SandboxMetrics) WritePrometheus(w io.Writer) error {
	var b bytes.Buffer
	m.mu.Lock()
	templates := slices.Sorted(maps.Keys(m.groups))
	labels := make([]string, len(templates))
	nodeLabel := ",node_id=" + sandboxMetricLabel(m.nodeID)
	for i, template := range templates {
		labels[i] = "template_id=" + sandboxMetricLabel(template) + nodeLabel
	}
	b.WriteString("# HELP cellglen_sandbox_active Active sandbox cgroups in the latest completed scan.\n# TYPE cellglen_sandbox_active gauge\n")
	for i, template := range templates {
		fmt.Fprintf(&b, "cellglen_sandbox_active{%s} %d\n", labels[i], m.groups[template].active)
	}
	b.WriteString("# HELP cellglen_sandbox_cpu_seconds_total CPU usage observed from sandbox cgroups in seconds.\n# TYPE cellglen_sandbox_cpu_seconds_total counter\n")
	for i, template := range templates {
		fmt.Fprintf(&b, "cellglen_sandbox_cpu_seconds_total{%s} %s\n", labels[i], formatFloat(m.groups[template].cpuSeconds))
	}
	b.WriteString("# HELP cellglen_sandbox_memory_current_bytes Current memory observed in sandbox cgroups in bytes.\n# TYPE cellglen_sandbox_memory_current_bytes histogram\n")
	for i, template := range templates {
		m.groups[template].memory.writePrometheus(&b, "cellglen_sandbox_memory_current_bytes", labels[i], sandboxMemoryBuckets[:])
	}
	b.WriteString("# HELP cellglen_sandbox_cpu_throttled_ratio Fraction of CPU quota periods throttled between sandbox samples.\n# TYPE cellglen_sandbox_cpu_throttled_ratio histogram\n")
	for i, template := range templates {
		m.groups[template].throttle.writePrometheus(&b, "cellglen_sandbox_cpu_throttled_ratio", labels[i], sandboxThrottleBuckets[:])
	}
	m.mu.Unlock()
	b.WriteString("# HELP cellglen_sandbox_metrics_dropped_total Sandbox samples or scans dropped during collection or export.\n# TYPE cellglen_sandbox_metrics_dropped_total counter\n")
	fmt.Fprintf(&b, "cellglen_sandbox_metrics_dropped_total %d\n", m.dropped.Load()+m.sink.DroppedCount())
	_, err := w.Write(b.Bytes())
	return err
}

var sandboxMetricLabelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func sandboxMetricLabel(s string) string { return `"` + sandboxMetricLabelEscaper.Replace(s) + `"` }

func (h *sandboxMetricHistogram) writePrometheus(b *bytes.Buffer, name, labels string, bounds []float64) {
	var count uint64
	for i, bound := range bounds {
		count += h.bins[i]
		fmt.Fprintf(b, "%s_bucket{%s,le=\"%s\"} %d\n", name, labels, formatFloat(bound), count)
	}
	count += h.bins[len(bounds)]
	fmt.Fprintf(b, "%s_bucket{%s,le=\"+Inf\"} %d\n%s_sum{%s} %s\n%s_count{%s} %d\n", name, labels, count, name, labels, formatFloat(h.sum), name, labels, count)
}
