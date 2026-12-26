package egressaudit

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Maintain bounds expiry and page-budget ring eviction even while there are no
// new observations.
func (s *Store) Maintain(ctx context.Context) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.persistenceFailed {
		return s.checkPersistenceLocked(ctx)
	}
	defer func() {
		if err != nil {
			s.persistenceUnavailable()
		}
	}()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "DELETE FROM records WHERE id IN (SELECT id FROM records WHERE last<? ORDER BY last,id LIMIT 256)", time.Now().Add(-Retention).UnixNano())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	capEvicted, err := s.evictForCapacityLocked(ctx, tx)
	if err != nil {
		return err
	}
	evicted := n + capEvicted
	c := s.Snapshot()
	c.Evicted += uint64(evicted)
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO metadata VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body", b); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	s.counterMu.Lock()
	s.counters.Evicted += uint64(evicted)
	s.counterMu.Unlock()
	return nil
}

// RenderMetrics has a fixed vocabulary and never emits sandbox/destination labels.
func RenderMetrics(c Counters) string {
	var b strings.Builder
	values := []struct {
		name, help string
		value      uint64
	}{
		{"queue_dropped_records_total", "Received audit records dropped at the bounded queue.", c.Queue},
		{"decode_dropped_records_total", "Received audit records rejected during decode.", c.Decode},
		{"store_dropped_records_total", "Received audit records discarded by storage.", c.Store},
		{"kernel_sequence_gaps_total", "Reliable missing kernel sequence positions.", c.Kernel},
		{"suppressed_packet_events_total", "Observation detail suppressed by firewall or DNS audit budgets.", c.Suppressed},
		{"evicted_records_total", "Observation records removed by retention.", c.Evicted},
		{"deduplicated_records_total", "Duplicate observations merged into retained records.", c.Deduplicated},
		{"dedup_evictions_total", "Bounded dedup state evictions.", c.DedupEvicted},
		{"unknown_intervals_total", "Intervals whose lost event count is unknown.", c.Unknown},
	}
	for _, v := range values {
		n := "sandbox_node_egress_audit_" + v.name
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", n, v.help, n, n, v.value)
	}
	fmt.Fprintf(&b, "# HELP sandbox_node_egress_denied_packets_total Observed firewall denied packet deltas after counter baselines.\n# TYPE sandbox_node_egress_denied_packets_total counter\nsandbox_node_egress_denied_packets_total %d\n", c.DeniedPackets)
	fmt.Fprintf(&b, "# HELP sandbox_node_egress_domain_set_full_refusals_total DNS queries refused because the destination timeout set was full.\n# TYPE sandbox_node_egress_domain_set_full_refusals_total counter\nsandbox_node_egress_domain_set_full_refusals_total %d\n", c.DomainSetFull)
	available := 0
	if c.PersistenceAvailable {
		available = 1
	}
	fmt.Fprintf(&b, "# HELP sandbox_node_egress_audit_persistence_available Persistence has a successful bounded write proof.\n# TYPE sandbox_node_egress_audit_persistence_available gauge\nsandbox_node_egress_audit_persistence_available %d\n", available)
	return b.String()
}
