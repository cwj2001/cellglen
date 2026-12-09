package nflog

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"
)

type CounterSnapshot struct {
	Birth      string    `json:"birth"`
	Generation uint32    `json:"generation"`
	ObservedAt time.Time `json:"observedAt"`
	Denied     uint64    `json:"deniedPackets"`
	Suppressed uint64    `json:"suppressedEvents"`
}

// ParseCounters accepts only scoped named counters, not rule/payload output.
func ParseCounters(data []byte) (denied, suppressed uint64, err error) {
	if len(data) > 16384 {
		return 0, 0, errors.New("counter output exceeds bound")
	}
	var wire struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if d.Decode(&wire) != nil || d.Decode(new(any)) != io.EOF || len(wire.NFTables) > 8 {
		return 0, 0, errors.New("invalid counters")
	}
	seen := map[string]bool{}
	for _, obj := range wire.NFTables {
		if len(obj) != 1 {
			return 0, 0, errors.New("invalid counter object")
		}
		if _, ok := obj["metainfo"]; ok {
			continue
		}
		raw, ok := obj["counter"]
		if !ok {
			return 0, 0, errors.New("unexpected counter object")
		}
		var c struct {
			Family  string  `json:"family"`
			Table   string  `json:"table"`
			Name    string  `json:"name"`
			Packets *uint64 `json:"packets"`
			Bytes   *uint64 `json:"bytes"`
			Handle  uint64  `json:"handle"`
		}
		if json.Unmarshal(raw, &c) != nil || c.Family != "inet" || c.Table != "cellglen_egress" || c.Packets == nil || c.Bytes == nil || seen[c.Name] {
			return 0, 0, errors.New("invalid scoped counter")
		}
		seen[c.Name] = true
		switch c.Name {
		case "denied_packets":
			denied = *c.Packets
		case "audit_suppressed":
			suppressed = *c.Packets
		case "allowed_flows":
		default:
			return 0, 0, errors.New("unexpected counter name")
		}
	}
	if !seen["denied_packets"] || !seen["audit_suppressed"] {
		return 0, 0, errors.New("missing audit counter")
	}
	return denied, suppressed, nil
}

type CounterTracker struct {
	previous    CounterSnapshot
	initialized bool
}

// Delta does not invent a baseline or subtract through a reset.
func (t *CounterTracker) Delta(s CounterSnapshot) (denied, suppressed uint64, unknown bool) {
	if s.Birth == "" || s.Generation == 0 || s.ObservedAt.IsZero() {
		return 0, 0, true
	}
	if !t.initialized {
		t.previous = s
		t.initialized = true
		return 0, 0, true
	}
	p := t.previous
	t.previous = s
	if p.Birth != s.Birth || p.Generation != s.Generation || !s.ObservedAt.After(p.ObservedAt) || s.Denied < p.Denied || s.Suppressed < p.Suppressed {
		return 0, 0, true
	}
	return s.Denied - p.Denied, s.Suppressed - p.Suppressed, false
}
