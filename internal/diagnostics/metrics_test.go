package diagnostics

import (
	"math"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
)

func metricFamilies(t *testing.T, text string) map[string]*dto.MetricFamily {
	t.Helper()
	var parser expfmt.TextParser
	families, err := parser.TextToMetricFamilies(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	for name, family := range families {
		if family.GetType() != dto.MetricType_GAUGE || family.GetHelp() == "" {
			t.Fatalf("missing gauge metadata: %s", name)
		}
		for _, sample := range family.Metric {
			value := sample.GetGauge().GetValue()
			if math.IsNaN(value) || math.IsInf(value, 0) {
				t.Fatalf("nonfinite sample: %s", name)
			}
		}
	}
	return families
}

func metricValue(t *testing.T, families map[string]*dto.MetricFamily, name string) float64 {
	t.Helper()
	family := families["sandbox_node_"+name]
	if family == nil || len(family.Metric) != 1 {
		t.Fatalf("missing unique metric %s", name)
	}
	return family.Metric[0].GetGauge().GetValue()
}

func metricsNode() Node {
	tracked := 3
	return Node{Version: Version, ObservedAt: time.Unix(1700000000, 500000000), Availability: "available", Capacity: &Capacity{
		Availability: "available", ObservedAt: time.Unix(1699999999, 0), MemoryPolicy: "guaranteed",
		MemoryPoolBytes: 4096, CommittedMemoryBytes: 1024, PendingMemoryBytes: 512, AvailableMemoryBytes: 2560,
		ClaimedCPUMilli: 250, AvailableCPUMilli: 1750, CapacityCPUMilli: 2000, TrackedResidents: &tracked, Waiting: 2,
		Unsupported: []string{"disk", "io", "processes", "file_descriptors", "network"},
	}}
}

func TestRenderMetricsCapacityAndUnknowns(t *testing.T) {
	for _, state := range []string{"available", "partial", "stale", "missing"} {
		t.Run(state, func(t *testing.T) {
			n := metricsNode()
			if state != "available" {
				n.Availability = "partial"
			}
			switch state {
			case "partial":
				n.Capacity.Availability = "partial"
			case "stale":
				n.Capacity.Availability, n.Capacity.Stale = "partial", true
			case "missing":
				n.Capacity = nil
			}
			text, err := RenderMetrics(n)
			if err != nil {
				t.Fatal(err)
			}
			families := metricFamilies(t, text)
			if metricValue(t, families, "diagnostic_observed_timestamp_seconds") != 1700000000.5 {
				t.Fatal("capture timestamp lost")
			}
			if state == "available" {
				for name, want := range map[string]float64{"memory_pool_bytes": 4096, "memory_committed_bytes": 1024, "memory_pending_bytes": 512, "memory_available_bytes": 2560, "cpu_claimed_millicores": 250, "cpu_available_millicores": 1750, "cpu_capacity_millicores": 2000, "startup_waiters": 2} {
					if got := metricValue(t, families, name); got != want {
						t.Fatalf("%s=%v want %v", name, got, want)
					}
				}
			} else {
				for name := range families {
					if strings.HasPrefix(name, "sandbox_node_memory_") || strings.HasPrefix(name, "sandbox_node_cpu_") || name == "sandbox_node_startup_waiters" {
						t.Fatalf("unknown capacity presented as usable measurement: %s", name)
					}
				}
			}
			if state == "missing" {
				for _, name := range []string{"capacity_observed_timestamp_seconds", "capacity_stale", "tracked_residents", "bound_supported"} {
					if families["sandbox_node_"+name] != nil {
						t.Fatalf("missing observation fabricated %s", name)
					}
				}
			} else {
				if metricValue(t, families, "tracked_residents") != 3 {
					t.Fatal("independent ledger row count lost")
				}
				if len(families["sandbox_node_bound_supported"].Metric) != 5 {
					t.Fatal("unsupported domains lost")
				}
				want := float64(0)
				if state == "stale" {
					want = 1
				}
				if metricValue(t, families, "capacity_stale") != want {
					t.Fatal("staleness lost")
				}
			}
		})
	}
	n := metricsNode()
	n.Capacity.TrackedResidents = nil
	text, err := RenderMetrics(n)
	if err != nil || metricFamilies(t, text)["sandbox_node_tracked_residents"] != nil {
		t.Fatal("nil resident count became zero")
	}
}

func TestRenderMetricsRejectsLabelInjectionAndInvalidNumbers(t *testing.T) {
	for _, mutate := range []func(*Node){
		func(n *Node) { n.Availability = "arbitrary\"state" },
		func(n *Node) { n.Capacity.Unsupported[0] = "unknown" },
		func(n *Node) { n.Capacity.MemoryPoolBytes = -1 },
		func(n *Node) { n.ObservedAt = time.Time{} },
	} {
		n := metricsNode()
		mutate(&n)
		if text, err := RenderMetrics(n); err == nil || text != "" {
			t.Fatal("invalid observation produced partial scrape")
		}
	}
}

func TestRenderMetricsMaximumProjectionFitsWholeResponse(t *testing.T) {
	n := metricsNode()
	maximum := int64(1<<63 - 1)
	n.Capacity.MemoryPoolBytes, n.Capacity.CommittedMemoryBytes = maximum, maximum
	text, err := RenderMetrics(n)
	if err != nil || len(text) > MaxResponseBytes || !strings.HasSuffix(text, "\n") {
		t.Fatalf("maximum projection not a complete bounded scrape: bytes=%d err=%v", len(text), err)
	}
	if metricValue(t, metricFamilies(t, text), "memory_pool_bytes") != float64(maximum) {
		t.Fatal("maximum capacity value lost")
	}
}

func TestRenderMetricsDiskQuotaSupportedAndOmittedWhenPartial(t *testing.T) {
	diskMetricsNode := func() Node {
		n := metricsNode()
		n.Capacity.Unsupported = []string{"io", "processes", "file_descriptors", "network"}
		n.Capacity.Disk = &DiskCapacity{
			PoolBytes: 8 << 30, CommittedBytes: 2 << 30, PendingBytes: 1 << 30, AvailableBytes: 6 << 30,
			HeadroomBytes: 1 << 30, RecoveryReserveBytes: 1 << 30,
			InodePool: 512, CommittedInodes: 128, PendingInodes: 64, AvailableInodes: 384,
			HeadroomInodes: 100, RecoveryReserveInodes: 100,
			MaxSandboxDiskBytes: 1 << 30, MaxSandboxInodes: 65536, PerSandboxHostInodes: 64,
			CacheBudgetBytes: 4 << 30, CacheCommittedBytes: 1 << 30, CacheAvailableBytes: 3 << 30,
			CacheBudgetInodes: 128, CacheCommittedInodes: 16, CacheAvailableInodes: 112,
		}
		return n
	}

	text, err := RenderMetrics(diskMetricsNode())
	if err != nil {
		t.Fatalf("RenderMetrics failed for disk-supported capacity: %v", err)
	}
	families := metricFamilies(t, text)
	var diskSupportedSample *float64
	for _, sample := range families["sandbox_node_bound_supported"].Metric {
		for _, label := range sample.Label {
			if label.GetName() == "bound" && label.GetValue() == "disk" {
				v := sample.GetGauge().GetValue()
				diskSupportedSample = &v
			}
		}
	}
	if diskSupportedSample == nil || *diskSupportedSample != 1 {
		t.Fatalf("expected sandbox_node_bound_supported{bound=\"disk\"} == 1, got %v", diskSupportedSample)
	}
	for name, want := range map[string]float64{
		"disk_pool_bytes":            float64(8 << 30),
		"disk_committed_bytes":       float64(2 << 30),
		"disk_pending_bytes":         float64(1 << 30),
		"disk_available_bytes":       float64(6 << 30),
		"disk_inode_pool":            512,
		"disk_committed_inodes":      128,
		"disk_available_inodes":      384,
		"disk_cache_budget_bytes":    float64(4 << 30),
		"disk_cache_committed_bytes": float64(1 << 30),
		"disk_cache_available_bytes": float64(3 << 30),
	} {
		if got := metricValue(t, families, name); got != want {
			t.Fatalf("%s=%v want %v", name, got, want)
		}
	}

	// Partial/stale frame must omit disk gauges while keeping bound_supported{bound="disk"} == 1.
	partial := diskMetricsNode()
	partial.Availability = "partial"
	partial.Capacity.Availability = "partial"
	partialText, err := RenderMetrics(partial)
	if err != nil {
		t.Fatal(err)
	}
	for name := range metricFamilies(t, partialText) {
		if strings.HasPrefix(name, "sandbox_node_disk_") {
			t.Fatalf("partial capacity emitted disk gauge %s", name)
		}
	}

	// Inconsistent combinations (disk omitted from Unsupported with nil Disk, or disk in Unsupported with non-nil Disk) must fail.
	bad1 := diskMetricsNode()
	bad1.Capacity.Disk = nil
	if _, err := RenderMetrics(bad1); err == nil {
		t.Fatal("accepted disk-supported without DiskCapacity")
	}
	bad2 := metricsNode()
	bad2.Capacity.Disk = diskMetricsNode().Capacity.Disk
	if _, err := RenderMetrics(bad2); err == nil {
		t.Fatal("accepted disk-unsupported with non-nil DiskCapacity")
	}

	// Maximum int64 values with DiskCapacity must still fit MaxResponseBytes.
	maxNode := diskMetricsNode()
	maximum := int64(1<<63 - 1)
	maxNode.Capacity.MemoryPoolBytes = maximum
	maxNode.Capacity.Disk.PoolBytes = maximum
	maxNode.Capacity.Disk.CacheBudgetBytes = maximum
	maxText, err := RenderMetrics(maxNode)
	if err != nil || len(maxText) > MaxResponseBytes {
		t.Fatalf("max disk metrics exceeded bound: len=%d err=%v", len(maxText), err)
	}
}
