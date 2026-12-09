package nflog

import (
	"testing"
	"time"
)

func TestCounterProjectionAndDiscontinuity(t *testing.T) {
	good := `{"nftables":[{"metainfo":{"version":"1"}},{"counter":{"family":"inet","table":"cellglen_egress","name":"denied_packets","packets":100,"bytes":200}},{"counter":{"family":"inet","table":"cellglen_egress","name":"audit_suppressed","packets":20,"bytes":40}}]}`
	denied, suppressed, err := ParseCounters([]byte(good))
	if err != nil || denied != 100 || suppressed != 20 {
		t.Fatalf("projection %d %d %v", denied, suppressed, err)
	}
	for _, bad := range []string{`{}`, `{"nftables":[{"counter":{"family":"inet","table":"foreign","name":"denied_packets","packets":1,"bytes":1}}]}`, `{"nftables":[{"counter":{"family":"inet","table":"cellglen_egress","name":"denied_packets","packets":-1,"bytes":1}}]}`} {
		if _, _, err = ParseCounters([]byte(bad)); err == nil {
			t.Fatal("accepted invalid counter projection")
		}
	}
	var tracker CounterTracker
	now := time.Now()
	s := CounterSnapshot{Birth: "birth", Generation: 1, ObservedAt: now, Denied: 100, Suppressed: 20}
	if _, _, unknown := tracker.Delta(s); !unknown {
		t.Fatal("invented baseline")
	}
	s.ObservedAt = now.Add(time.Second)
	s.Denied = 105
	s.Suppressed = 22
	if d, a, u := tracker.Delta(s); u || d != 5 || a != 2 {
		t.Fatal("wrong delta", d, a, u)
	}
	s.ObservedAt = now.Add(2 * time.Second)
	s.Denied = 1
	if d, a, u := tracker.Delta(s); !u || d != 0 || a != 0 {
		t.Fatal("subtracted through counter reset")
	}
	s.Birth = "new-birth"
	s.ObservedAt = now.Add(3 * time.Second)
	if _, _, u := tracker.Delta(s); !u {
		t.Fatal("accepted foreign birth baseline")
	}
}
