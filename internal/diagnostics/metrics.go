package diagnostics

import (
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// RenderMetrics renders the summary projection as Prometheus text 0.0.4. The
// caller must first validate the summary and its pinned execution owner through
// the normal diagnostic pipeline. Only fixed vocabularies enter labels;
// owner identity belongs to the scrape target.
// No partial text is returned on failure, including an encoded response over 64 KiB.
func RenderMetrics(n Node) (string, error) {
	w := metricsWriter{}
	renderMetrics(&w, n)
	if w.invalid {
		return "", errors.New("metrics observation unavailable")
	}
	return w.text.String(), nil
}

// FleetObservation joins a validated summary to its controller-pinned node ID.
// A nil summary indicates that the controller could not collect this node.
type FleetObservation struct {
	NodeID  string
	Summary *Node
}

// WriteFleetMetrics emits contiguous metric families and one metadata header
// per family, while only adding the controller's stable node ID as a label.
func WriteFleetMetrics(out io.Writer, observations []FleetObservation) error {
	if len(observations) == 0 {
		return nil
	}
	const maxFleetMetricBytes = 16 << 20
	w := metricsWriter{families: make(map[string]*strings.Builder)}
	for _, obs := range observations {
		w.nodeLabel = "node_id=" + strconv.Quote(obs.NodeID)
		w.gauge("diagnostic_scrape_success", "Whether the controller collected a valid summary from this node.", "", boolNumber(obs.Summary != nil))
		if obs.Summary != nil {
			renderMetrics(&w, *obs.Summary)
		}
		if w.invalid || w.written > maxFleetMetricBytes {
			return errors.New("fleet metrics observation unavailable")
		}
	}
	names := make([]string, 0, len(w.families))
	for name := range w.families {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if _, err := io.WriteString(out, w.families[name].String()); err != nil {
			return err
		}
	}
	return nil
}

func renderMetrics(w *metricsWriter, n Node) {
	if n.Version != Version || n.ObservedAt.IsZero() {
		w.invalid = true
	}
	w.state("diagnostic_availability", "Availability of the diagnostic observation, not node readiness.", "", n.Availability, "available", "partial", "unavailable")
	w.timestamp("diagnostic_observed_timestamp_seconds", "Summary capture time, not a physical resource sample or readiness probe.", "", n.ObservedAt)
	if c := n.Capacity; c != nil {
		w.state("capacity_availability", "Availability of the capacity projection, not admission authorization.", "", c.Availability, "available", "partial", "unavailable")
		w.timestamp("capacity_observed_timestamp_seconds", "Cached capacity frame sample time.", "", c.ObservedAt)
		w.gauge("capacity_stale", "Whether the included capacity frame is stale.", "", boolNumber(c.Stale))
		if c.TrackedResidents != nil {
			w.gauge("tracked_residents", "Resource ledger rows independently counted by the summary, not live VMs or cleanup backlog.", "", int64(*c.TrackedResidents))
		}
		var seen uint8
		w.family("bound_supported", "Whether the capacity projection implements this protection domain; zero means unsupported.")
		for _, bound := range c.Unsupported {
			var bit uint8
			switch bound {
			case "disk":
				bit = 1
			case "io":
				bit = 2
			case "processes":
				bit = 4
			case "file_descriptors":
				bit = 8
			case "network":
				bit = 16
			default:
				w.invalid = true
			}
			if seen&bit != 0 {
				w.invalid = true
			}
			seen |= bit
		}
		diskSupported := seen&1 == 0
		if diskSupported {
			if seen != 30 || c.Disk == nil {
				w.invalid = true
			}
		} else {
			if seen != 31 || c.Disk != nil {
				w.invalid = true
			}
		}
		w.sample(`{bound="disk"}`, boolNumber(diskSupported))
		for _, bound := range []string{"io", "processes", "file_descriptors", "network"} {
			w.sample(`{bound="`+bound+`"}`, 0)
		}
		// These nonpointer fields cannot distinguish unknown from real zero in
		// partial/stale projections. Omit all of them unless the frame is usable.
		if n.Availability == "available" && c.Availability == "available" && !c.Stale {
			for _, m := range []struct {
				name, help string
				value      int64
			}{
				{"memory_pool_bytes", "Configured memory promise pool, not measured RSS.", c.MemoryPoolBytes},
				{"memory_committed_bytes", "Committed memory promises, not measured RSS.", c.CommittedMemoryBytes},
				{"memory_pending_bytes", "Pending startup memory promises.", c.PendingMemoryBytes},
				{"memory_available_bytes", "Cached startup memory headroom, not a future allocation guarantee.", c.AvailableMemoryBytes},
				{"cpu_claimed_millicores", "Claimed startup CPU in millicores, not CPU usage.", c.ClaimedCPUMilli},
				{"cpu_available_millicores", "Cached startup CPU headroom in millicores.", c.AvailableCPUMilli},
				{"cpu_capacity_millicores", "Cached startup CPU capacity in millicores, not a long-term guarantee.", c.CapacityCPUMilli},
				{"startup_waiters", "Startup claim waiters, not operation or cleanup backlog.", int64(c.Waiting)},
			} {
				w.gauge(m.name, m.help, "", m.value)
			}
			if d := c.Disk; d != nil {
				for _, m := range []struct {
					name, help string
					value      int64
				}{
					{"disk_pool_bytes", "Configured physical private disk pool ceiling in bytes.", d.PoolBytes},
					{"disk_committed_bytes", "Committed worst-case sandbox private disk bytes, including UNKNOWN custody.", d.CommittedBytes},
					{"disk_pending_bytes", "Pending startup sandbox private disk bytes.", d.PendingBytes},
					{"disk_available_bytes", "Cached physical disk byte headroom bounded by pool, headroom, recovery reserve and unconsumed promises.", d.AvailableBytes},
					{"disk_headroom_bytes", "Configured physical disk headroom excluded from ordinary admission.", d.HeadroomBytes},
					{"disk_recovery_reserve_bytes", "Configured physical disk recovery reserve excluded from ordinary admission.", d.RecoveryReserveBytes},
					{"disk_inode_pool", "Configured host inode pool ceiling for admitted sandboxes.", d.InodePool},
					{"disk_committed_inodes", "Committed host inode reservations for admitted sandboxes, including UNKNOWN custody.", d.CommittedInodes},
					{"disk_pending_inodes", "Pending startup host inode reservations.", d.PendingInodes},
					{"disk_available_inodes", "Cached physical host inode headroom bounded by pool, headroom, recovery reserve and unconsumed promises.", d.AvailableInodes},
					{"disk_cache_budget_bytes", "Configured host-side template, snapshot and staging cache byte budget.", d.CacheBudgetBytes},
					{"disk_cache_committed_bytes", "Committed host-side cache and snapshot byte reservations.", d.CacheCommittedBytes},
					{"disk_cache_available_bytes", "Cached remaining host-side cache byte budget.", d.CacheAvailableBytes},
					{"disk_cache_budget_inodes", "Configured host-side template, snapshot and staging cache host inode budget.", d.CacheBudgetInodes},
					{"disk_cache_committed_inodes", "Committed host-side cache and snapshot host inode reservations.", d.CacheCommittedInodes},
					{"disk_cache_available_inodes", "Cached remaining host-side cache host inode budget.", d.CacheAvailableInodes},
				} {
					w.gauge(m.name, m.help, "", m.value)
				}
			}
		}
	} else {
		w.state("capacity_availability", "Availability of the capacity projection, not admission authorization.", "", "unavailable", "available", "partial", "unavailable")
	}
}

func boolNumber(value bool) int64 {
	if value {
		return 1
	}
	return 0
}

type metricsWriter struct {
	text      strings.Builder
	families  map[string]*strings.Builder // nil for an individual node scrape
	current   *strings.Builder
	name      string
	nodeLabel string
	written   int
	invalid   bool
}

func (w *metricsWriter) reserve(n int) bool {
	if w.invalid || w.families == nil && n > MaxResponseBytes-w.written {
		w.invalid = true
		return false
	}
	w.written += n
	return true
}

func (w *metricsWriter) write(parts ...string) {
	for _, part := range parts {
		if !w.reserve(len(part)) {
			return
		}
		w.current.WriteString(part)
	}
}

func (w *metricsWriter) writeBytes(value []byte) {
	if w.reserve(len(value)) {
		w.current.Write(value)
	}
}

func (w *metricsWriter) family(name, help string) {
	w.name = name
	if w.families == nil {
		w.current = &w.text
	} else {
		if prior := w.families[name]; prior != nil {
			w.current = prior
			return
		}
		w.current = new(strings.Builder)
		w.families[name] = w.current
	}
	w.write("# HELP sandbox_node_", name, " ", help, "\n# TYPE sandbox_node_", name, " gauge\n")
}

func (w *metricsWriter) sampleName(labels string) {
	w.write("sandbox_node_", w.name)
	switch {
	case w.nodeLabel == "":
		w.write(labels)
	case labels == "":
		w.write("{", w.nodeLabel, "}")
	default:
		w.write("{", w.nodeLabel, ",", labels[1:])
	}
	w.write(" ")
}
func (w *metricsWriter) gauge(name, help, labels string, value int64) {
	w.family(name, help)
	w.sample(labels, value)
}
func (w *metricsWriter) sample(labels string, value int64) {
	if value < 0 {
		w.invalid = true
		return
	}
	var buf [20]byte
	w.sampleName(labels)
	w.writeBytes(strconv.AppendInt(buf[:0], value, 10))
	w.write("\n")
}
func (w *metricsWriter) state(name, help, prefix, state string, vocabulary ...string) {
	w.family(name, help)
	w.stateSamples(prefix, state, vocabulary...)
}
func (w *metricsWriter) stateSamples(prefix, state string, vocabulary ...string) {
	valid := false
	for _, candidate := range vocabulary {
		if candidate == state {
			valid = true
		}
	}
	if !valid {
		w.invalid = true
		return
	}
	if prefix == "" {
		prefix = "{"
	}
	for _, candidate := range vocabulary {
		w.sample(prefix+`state="`+candidate+`"}`, boolNumber(candidate == state))
	}
}
func (w *metricsWriter) timestamp(name, help, labels string, value time.Time) {
	if value.IsZero() {
		return
	}
	w.family(name, help)
	w.timeSample(labels, value)
}
func (w *metricsWriter) timeSample(labels string, value time.Time) {
	if value.IsZero() {
		return
	}
	var buf [32]byte
	encoded := strconv.AppendFloat(buf[:0], float64(value.Unix())+float64(value.Nanosecond())/1e9, 'f', -1, 64)
	w.sampleName(labels)
	w.writeBytes(encoded)
	w.write("\n")
}
