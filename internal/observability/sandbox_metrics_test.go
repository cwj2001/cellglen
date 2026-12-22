package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

func TestSandboxMetricsConfigRetention(t *testing.T) {
	for _, value := range []string{
		`{"enabled":true,"maxBytes":0}`, `{"enabled":true,"maxBackups":0}`,
		`{"maxBytes":null}`, `{"maxBackups":null}`, `{"maxBytes":-1}`, `{"maxBackups":-1}`,
		`{"maxBytes":9223372036854775808}`, `{"maxBytes":9223372036854775807,"maxBackups":63}`,
		`{"maxBackups":4}`, `{"maxBytes":16777217}`, `{"queueSize":65537}`, `{"intervalSeconds":-1}`,
		`{"jsonlPath":"relative.jsonl"}`, `{"jsonlPath":"/tmp/../private/metrics.jsonl"}`, `{"unexpected":true}`,
		`null`, `{"enabled":null}`, `{"jsonlPath":null}`, `{"Enabled":true}`,
		`{"maxBytes":0,"maxBytes":16777216}`, `{"maxBackups":3,"maxBackups":2}`, `{"enabled":false,"enabled":true}`,
	} {
		var c SandboxMetricsConfig
		if err := json.Unmarshal([]byte(value), &c); err == nil {
			t.Errorf("accepted %s", value)
		}
	}
	for _, value := range []string{
		`{"enabled":true}`, `{"enabled":true,"jsonlPath":"/private/metrics.jsonl"}`,
		`{"maxBytes":16777216,"maxBackups":3}`, `{"maxBytes":1048576,"maxBackups":63}`,
	} {
		var c SandboxMetricsConfig
		if err := json.Unmarshal([]byte(value), &c); err != nil {
			t.Errorf("rejected %s: %v", value, err)
		}
	}
	for _, c := range []*SandboxMetricsConfig{{QueueSize: -1}, {MaxBytes: math.MaxInt64}, {MaxBackups: math.MaxInt}, {IntervalSeconds: 3601}} {
		if err := c.Validate(); err == nil {
			t.Errorf("accepted invalid Go config %+v", c)
		}
	}
	for _, c := range []*SandboxMetricsConfig{nil, {}, {Enabled: true}} {
		sink, err := OpenSandboxMetricsSink(c)
		if err != nil || sink != nil {
			t.Fatalf("opened a sink without explicit JSONL opt-in: %v, %v", sink, err)
		}
	}
}

func TestSandboxMetricsAggregatesLiveSamplesWithoutSandboxLabels(t *testing.T) {
	m := NewSandboxMetrics("worker-1", nil)
	memory := uint64(32 << 20)
	ratio := .12
	m.Observe(SandboxMetricsSample{SandboxID: "private-vm-a", TemplateID: "edge", CPUUsageDeltaUS: 550000, MemoryCurrentBytes: &memory, CPUThrottledRatio: &ratio})
	m.Observe(SandboxMetricsSample{SandboxID: "private-vm-b", TemplateID: "edge", CPUUsageDeltaUS: 1950000, MemoryCurrentBytes: &memory})
	m.Observe(SandboxMetricsSample{SandboxID: "private-vm-c", TemplateID: "base", CPUUsageDeltaUS: 8000000})
	m.Drop()
	m.FinishSweep(true)
	text := renderSandboxMetrics(t, m)
	for series, want := range map[string]string{
		`cellglen_sandbox_active{template_id="edge",node_id="worker-1"}`:                                "2",
		`cellglen_sandbox_active{template_id="base",node_id="worker-1"}`:                                "1",
		`cellglen_sandbox_cpu_seconds_total{template_id="edge",node_id="worker-1"}`:                     "2.5",
		`cellglen_sandbox_cpu_seconds_total{template_id="base",node_id="worker-1"}`:                     "8",
		`cellglen_sandbox_memory_current_bytes_count{template_id="edge",node_id="worker-1"}`:            "2",
		`cellglen_sandbox_memory_current_bytes_bucket{template_id="edge",node_id="worker-1",le="+Inf"}`: "2",
		`cellglen_sandbox_memory_current_bytes_count{template_id="base",node_id="worker-1"}`:            "0",
		`cellglen_sandbox_cpu_throttled_ratio_count{template_id="edge",node_id="worker-1"}`:             "1",
		`cellglen_sandbox_cpu_throttled_ratio_bucket{template_id="edge",node_id="worker-1",le="0.1"}`:   "0",
		`cellglen_sandbox_cpu_throttled_ratio_bucket{template_id="edge",node_id="worker-1",le="0.25"}`:  "1",
		`cellglen_sandbox_metrics_dropped_total`:                                                        "1",
	} {
		if got := sampleValue(t, text, series); got != want {
			t.Errorf("%s = %s, want %s", series, got, want)
		}
	}
	if strings.Contains(text, "private-vm-") || strings.Contains(text, "sandbox_id") {
		t.Fatalf("sandbox identity exposed: %s", text)
	}
	m.Observe(SandboxMetricsSample{TemplateID: "edge", CPUUsageDeltaUS: 100000})
	m.FinishSweep(false)
	if got := sampleValue(t, renderSandboxMetrics(t, m), `cellglen_sandbox_active{template_id="edge",node_id="worker-1"}`); got != "2" {
		t.Errorf("partial sweep replaced the active gauge: %s", got)
	}
	m.FinishSweep(true)
	text = renderSandboxMetrics(t, m)
	if got := sampleValue(t, text, `cellglen_sandbox_active{template_id="edge",node_id="worker-1"}`); got != "0" {
		t.Errorf("exited sandboxes retained as active: %s", got)
	}
	if got := sampleValue(t, text, `cellglen_sandbox_cpu_seconds_total{template_id="edge",node_id="worker-1"}`); got != "2.6" {
		t.Errorf("aggregate CPU counter lost with the run: %s", got)
	}
}

func TestSandboxMetricsBoundsTemplateSeriesAcrossChurn(t *testing.T) {
	m := NewSandboxMetrics("node", nil)
	for i := range 80 {
		m.Observe(SandboxMetricsSample{TemplateID: fmt.Sprintf("short-lived-template-%d", i), CPUUsageDeltaUS: 1000000})
		m.FinishSweep(true)
	}
	text := renderSandboxMetrics(t, m)
	if n := strings.Count(text, "\ncellglen_sandbox_active{"); n != 65 {
		t.Fatalf("template churn published %d series instead of 64 plus overflow", n)
	}
	if got := sampleValue(t, text, `cellglen_sandbox_cpu_seconds_total{template_id="",node_id="node"}`); got != "16" {
		t.Fatalf("overflow work lost: %s", got)
	}
	if strings.Contains(text, `template_id="short-lived-template-79"`) {
		t.Fatal("template cardinality overflow emitted a new series")
	}
}

func TestSandboxMetricsSinkDropsWithoutWaitingForBlockedWriter(t *testing.T) {
	started := make(chan struct{})
	q := newBatchQueue(1, 1, time.Hour, func(ctx context.Context, _ []SandboxMetricsSample) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}, nil)
	sink := &SandboxMetricsSink{queue: q}
	deadline, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	defer sink.Close(deadline)
	if !sink.Emit(SandboxMetricsSample{SandboxID: "first"}) {
		t.Fatal("empty queue refused a valid sample")
	}
	select {
	case <-started:
	case <-deadline.Done():
		t.Fatal("writer never dequeued first sample")
	}
	if !sink.Emit(SandboxMetricsSample{SandboxID: "waiting"}) || sink.Emit(SandboxMetricsSample{SandboxID: "full"}) || sink.Emit(SandboxMetricsSample{SandboxID: strings.Repeat("s", 257)}) {
		t.Fatal("writer contention bypassed queue or ID limits")
	}
	expired, expire := context.WithCancel(t.Context())
	expire()
	if err := sink.Close(expired); !errors.Is(err, context.Canceled) {
		t.Fatalf("blocked backend prevented deadline-respecting close: %v", err)
	}
	if err := sink.Close(deadline); err != nil {
		t.Fatal(err)
	}
	if got := sink.DroppedCount(); got != 4 {
		t.Fatalf("lost sample accounting = %d, want 4", got)
	}
}

func renderSandboxMetrics(t *testing.T, m *SandboxMetrics) string {
	t.Helper()
	var b bytes.Buffer
	if err := m.WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}
