package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// HelperPingVerb checks daemon liveness without invoking a lifecycle operation.
const HelperPingVerb = "ping"

// HelperStatsVerb is a daemon-only, read-only RPC without arguments or input.
const HelperStatsVerb = "stats"

// HelperStats is the daemon's aggregate telemetry snapshot. It contains no
// sandbox identity, host path, process information, or diagnostics strings.
type HelperStats struct {
	WarmPoolDepth  uint64 `json:"warmPoolDepth"`
	WarmPoolHits   uint64 `json:"warmPoolHits"`
	WarmPoolMisses uint64 `json:"warmPoolMisses"`
	Prepare        uint64 `json:"prepare"`
	PrepareErrors  uint64 `json:"prepareErrors"`
	Teardown       uint64 `json:"teardown"`
	TeardownErrors uint64 `json:"teardownErrors"`
	NetUpdate      uint64 `json:"netUpdate"`
	ActiveSlots    uint64 `json:"activeSlots"`
}

// ReadHelperStats reads aggregate telemetry from the authenticated daemon socket
// without falling back to sudo. ok reports whether a snapshot was retrieved.
func ReadHelperStats(ctx context.Context, helper string) (HelperStats, bool, error) {
	res, used, err := CallHelperDaemon(ctx, helper, HelperStatsVerb, nil, nil)
	if !used || err != nil {
		return HelperStats{}, false, err
	}
	if res.FD != nil {
		_ = res.FD.Close()
		return HelperStats{}, false, errors.New("unexpected helper stats file descriptor")
	}
	body := bytes.TrimSpace(res.Output)
	if len(body) == 0 || body[0] != '{' {
		return HelperStats{}, false, errors.New("invalid helper stats response")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var snapshot HelperStats
	if err := dec.Decode(&snapshot); err != nil || dec.InputOffset() != int64(len(body)) {
		return HelperStats{}, false, errors.New("invalid helper stats response")
	}
	return snapshot, true, nil
}

// WritePrometheus writes unlabelled aggregate series to w.
func (s HelperStats) WritePrometheus(w io.Writer) error {
	for _, m := range [...]struct {
		name, kind, help string
		value            uint64
	}{
		{"warm_pool_depth", "gauge", "Unclaimed warm network namespaces.", s.WarmPoolDepth},
		{"warm_pool_hits_total", "counter", "Network preparations that found a usable warm namespace.", s.WarmPoolHits},
		{"warm_pool_misses_total", "counter", "Warm pool lookups without a usable namespace.", s.WarmPoolMisses},
		{"prepare_total", "counter", "Slot preparation attempts, including no-NIC spawns.", s.Prepare},
		{"prepare_errors_total", "counter", "Failed slot preparation attempts.", s.PrepareErrors},
		{"teardown_total", "counter", "Slot teardown attempts, including rollback.", s.Teardown},
		{"teardown_errors_total", "counter", "Failed slot teardown attempts, including asynchronous cleanup failures.", s.TeardownErrors},
		{"net_update_total", "counter", "Network update attempts on a locked slot.", s.NetUpdate},
		{"active_slots", "gauge", "Slots held in helper custody, including reservations without a live VMM.", s.ActiveSlots},
	} {
		if _, err := fmt.Fprintf(w, "# HELP cellglen_vmm_helper_%[1]s %[3]s\n# TYPE cellglen_vmm_helper_%[1]s %[2]s\ncellglen_vmm_helper_%[1]s %[4]d\n", m.name, m.kind, m.help, m.value); err != nil {
			return err
		}
	}
	return nil
}
