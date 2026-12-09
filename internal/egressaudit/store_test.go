package egressaudit

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress/nflog"
)

func privateAuditDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestStoreCursorRetentionAndRestart(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		_, err = s.Put(ctx, Record{SandboxID: "sandbox-a", First: now, Last: now, Count: 1, Verdict: "allow"})
		if err != nil {
			t.Fatal(err)
		}
	}
	p, err := s.Query(ctx, "sandbox-a", "", 1)
	if err != nil || len(p.Records) != 1 || p.NextCursor == "" {
		t.Fatalf("page: %#v %v", p, err)
	}
	if _, err = s.Query(ctx, "sandbox-b", p.NextCursor, 1); err == nil {
		t.Fatal("cursor crossed sandbox")
	}
	next, err := s.Query(ctx, "sandbox-a", p.NextCursor, 1)
	if err != nil || next.Records[0].ID <= p.Records[0].ID {
		t.Fatal("cursor did not advance", err)
	}
	s.Loss("collector_queue", 7, now)
	s.Loss("decode", 2, now)
	s.Loss("kernel_sequence", 3, now)
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := s.Snapshot()
	if c.Queue != 7 || c.Decode != 2 || c.Kernel != 3 || c.Unknown != 2 || c.IncompleteSince == nil {
		t.Fatalf("loss checkpoint: %#v", c)
	}
	if _, err = s.Query(ctx, "sandbox-a", p.NextCursor, 1); err == nil {
		t.Fatal("cursor survived restart")
	}
	_, err = s.Put(ctx, Record{SandboxID: "old", First: now.Add(-25 * time.Hour), Last: now.Add(-25 * time.Hour), Count: 1})
	if err != nil {
		t.Fatal(err)
	}
	old, err := s.Query(ctx, "old", "", 25)
	if err != nil || len(old.Records) != 0 {
		t.Fatal("expired record retained", err)
	}
}
func TestLossUnitsAndMetrics(t *testing.T) {
	s, err := Open(privateAuditDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.Loss("collector_queue", 13, time.Now())
	s.Loss("suppressed", 19, time.Now())
	s.Loss("overrun", 0, time.Now())
	c := s.Snapshot()
	if c.Queue != 13 || c.Suppressed != 19 || c.Unknown != 2 {
		t.Fatalf("counts: %#v", c)
	}
	text := RenderMetrics(c)
	if strings.Contains(text, "{") || !strings.Contains(text, "queue_dropped_records_total 13") {
		t.Fatal("unsafe or missing metrics")
	}
}

func TestBrokerAuditRecordValidationAndQuery(t *testing.T) {
	s, err := Open(privateAuditDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	now := time.Now().UTC()
	digest := strings.Repeat("a", 64)
	validAllow := Record{
		SandboxID:    "sandbox-broker",
		Owner:        "node-1",
		Slot:         2,
		Birth:        "birth-1",
		BootID:       "boot-1",
		PolicyDigest: digest,
		Generation:   1,
		Kind:         "broker_request",
		Packet: nflog.Packet{
			Family:        4,
			Protocol:      "tcp",
			SourceIP:      netip.MustParseAddr("172.30.0.2"),
			DestinationIP: netip.MustParseAddr("172.30.0.1"),
			Ports:         &nflog.Ports{Source: 0, Destination: 443},
		},
		Verdict: "allow",
		RuleID:  "broker:openai",
		Class:   "broker",
		Broker: &BrokerObservation{
			Host:   "api.openai.com",
			Port:   443,
			Method: "POST",
			Status: 200,
			Reason: "allowed",
		},
		First: now,
		Last:  now,
		Count: 1,
		Epoch: s.Epoch(),
	}
	if !ValidRecord(validAllow) {
		t.Fatalf("valid broker allow record rejected: %+v", validAllow)
	}

	validDeny := validAllow
	validDeny.Verdict = "deny"
	validDeny.RuleID = "broker:denied"
	validDeny.Broker = &BrokerObservation{
		Host:   "evil.example.com",
		Port:   443,
		Status: 403,
		Reason: "sni_not_granted",
	}
	if !ValidRecord(validDeny) {
		t.Fatalf("valid broker deny record rejected: %+v", validDeny)
	}

	// Reject malformed broker records (bad ruleID, missing Broker, unsafe reason).
	badRule := validAllow
	badRule.RuleID = "not-broker"
	if ValidRecord(badRule) {
		t.Fatal("accepted broker_request with non-broker ruleID")
	}
	badReason := validDeny
	badReason.Broker = &BrokerObservation{Host: "api.openai.com", Reason: "secret=sk-leak"}
	if ValidRecord(badReason) {
		t.Fatal("accepted broker_request with unsafe reason characters")
	}
	badMissing := validAllow
	badMissing.Broker = nil
	if ValidRecord(badMissing) {
		t.Fatal("accepted broker_request with nil Broker observation")
	}

	ctx := context.Background()
	if _, err := s.Put(ctx, validAllow); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(ctx, validDeny); err != nil {
		t.Fatal(err)
	}
	page, err := s.Query(ctx, "sandbox-broker", "", 25)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Records) != 2 {
		t.Fatalf("expected 2 broker audit records, got %d", len(page.Records))
	}
	if page.Records[0].RuleID != "broker:openai" || page.Records[0].Broker == nil || page.Records[0].Broker.Status != 200 {
		t.Fatalf("unexpected first broker audit record: %+v", page.Records[0])
	}
	if page.Records[1].Verdict != "deny" || page.Records[1].Broker == nil || page.Records[1].Broker.Reason != "sni_not_granted" {
		t.Fatalf("unexpected second broker audit record: %+v", page.Records[1])
	}
}
