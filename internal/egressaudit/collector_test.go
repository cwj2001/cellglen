package egressaudit

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress/nflog"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestQueueExactLossAndNamespaceShare(t *testing.T) {
	s, err := Open(privateAuditDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := &Collector{store: s, queue: make(chan observation, QueueSize), shares: make(map[int]int)}
	for range NamespaceShare + 17 {
		c.Offer(1, firecracker.AuditMessage{Kind: "packet"})
	}
	if got := s.Snapshot().Queue; got != 17 {
		t.Fatalf("queue dropped %d, want 17", got)
	}
	if !c.Offer(2, firecracker.AuditMessage{Kind: "packet"}) {
		t.Fatal("one namespace exhausted another's share")
	}
	c.Offer(1, firecracker.AuditMessage{Kind: "loss", Reason: "decode", LostCountKnown: true, Count: 9})
	if got := s.Snapshot(); got.Decode != 9 || got.Queue != 17 {
		t.Fatalf("double-counted helper loss: %#v", got)
	}
}
func TestDeniedIdleWindowAndAllowedFlowIdentity(t *testing.T) {
	s, err := Open(privateAuditDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := &Collector{store: s, owner: "node", shares: make(map[int]int), binding: func(slot int, birth string) (string, string, bool) {
		return "sid", "digest", slot == 1 && birth == "birth"
	}}
	cache := map[string]cached{}
	now := time.Now().UTC()
	p := nflog.Packet{Family: 4, Protocol: "tcp", SourceIP: netip.MustParseAddr("172.30.0.2"), DestinationIP: netip.MustParseAddr("203.0.113.1"), Ports: &nflog.Ports{Source: 1234, Destination: 443}, HasSequence: true, Sequence: 1}
	m := firecracker.AuditMessage{Kind: "packet", SandboxID: "sid", Birth: "birth", BootID: "boot", PolicyDigest: "digest", Generation: 1, ReceivedAt: now, Packet: &p, Verdict: "deny", RuleID: "deny"}
	for _, offset := range []time.Duration{0, 29 * time.Second, 60 * time.Second} {
		m.ReceivedAt = now.Add(offset)
		c.process(context.Background(), observation{1, m}, cache)
	}
	page, err := s.Query(context.Background(), "sid", "", 25)
	if err != nil || len(page.Records) != 2 || page.Records[0].Count != 2 || page.Records[0].Kind != "denied_attempt_window" {
		t.Fatalf("denied windows %#v %v", page, err)
	}
	m.Verdict = "allow"
	m.RuleID = "allow"
	for _, sequence := range []uint32{10, 10, 11} {
		p.Sequence = sequence
		c.process(context.Background(), observation{1, m}, cache)
	}
	page, err = s.Query(context.Background(), "sid", "", 25)
	if err != nil || len(page.Records) != 4 || page.Records[2].Count != 2 {
		t.Fatalf("allowed dedup %#v %v", page, err)
	}
	// A repeated sequence is the same flow only within the idle window.
	for _, offset := range []time.Duration{29 * time.Second, 59 * time.Second} {
		m.ReceivedAt = now.Add(60*time.Second + offset)
		c.process(context.Background(), observation{1, m}, cache)
	}
	page, err = s.Query(context.Background(), "sid", "", 25)
	if err != nil || len(page.Records) != 5 || page.Records[3].Count != 2 || page.Records[4].Count != 1 {
		t.Fatalf("allowed idle expiry %#v %v", page, err)
	}
	m.Birth = "reused"
	c.process(context.Background(), observation{1, m}, cache)
	if s.Snapshot().Decode != 1 {
		t.Fatal("late slot event attached to successor")
	}
}
