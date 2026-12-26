package egressaudit

import (
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress/nflog"
)

func TestDNSRefusalRecordAndCapacityCounter(t *testing.T) {
	dir := privateAuditDir(t)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s != nil {
			_ = s.Close()
		}
	})
	now := time.Now().UTC()
	const sandbox = "sandbox-dns"
	rec := Record{
		SandboxID: sandbox, Owner: "node-a", Slot: 2, Birth: "birth-1",
		BootID: "00000000-0000-0000-0000-000000000001", PolicyDigest: strings.Repeat("a", 64), Generation: 1,
		Kind: "dns_refused_window", Verdict: "deny", Class: "dns", RuleID: "dns:refused",
		Packet: nflog.Packet{Family: 4, Protocol: "udp", Ports: &nflog.Ports{Destination: 53}},
		DNS:    &DNSObservation{QName: "api.example.com", QType: "A", Reason: "domain_set_full"},
		First:  now, Last: now.Add(time.Millisecond), Count: 3, Epoch: s.Epoch(),
	}
	for _, reason := range []string{"domain_not_permitted", "domain_denied", "unsupported_qtype", "protected_destination", "broker_unprovisioned", "domain_set_full", "unauthorized", "malformed_query"} {
		for _, q := range []struct{ name, qtype string }{{strings.Repeat("a", 253), "A"}, {"api.example.com", "AAAA"}, {"_overflow_", "OTHER"}, {"", "INVALID"}} {
			r := rec
			r.DNS = &DNSObservation{q.name, q.qtype, reason}
			if !ValidRecord(r) {
				t.Fatalf("valid DNS tuple rejected: %+v", r.DNS)
			}
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Record)
	}{
		{"non-dns", func(r *Record) { r.Kind, r.Class, r.RuleID = "denied_attempt_window", "deny", "terminal-deny" }},
		{"class", func(r *Record) { r.Class = "workload" }},
		{"verdict", func(r *Record) { r.Verdict = "allow" }},
		{"rule", func(r *Record) { r.RuleID = "terminal-deny" }},
		{"broker", func(r *Record) { r.Broker = &BrokerObservation{Reason: "denied"} }},
		{"missing dns", func(r *Record) { r.DNS = nil }},
		{"uppercase name", func(r *Record) { r.DNS.QName = "Example.COM" }},
		{"wire bytes", func(r *Record) { r.DNS.QName = "api\x00.example.com" }},
		{"oversized name", func(r *Record) { r.DNS.QName = strings.Repeat("a", 254) }},
		{"qtype", func(r *Record) { r.DNS.QType = "MX" }},
		{"reason", func(r *Record) { r.DNS.Reason = "other" }},
		{"family", func(r *Record) { r.Packet.Family = 6 }},
		{"protocol", func(r *Record) { r.Packet.Protocol = "other" }},
		{"missing ports", func(r *Record) { r.Packet.Ports = nil }},
		{"port", func(r *Record) { r.Packet.Ports = &nflog.Ports{Destination: 54} }},
		{"owner", func(r *Record) { r.Owner = "" }},
		{"bootID", func(r *Record) { r.BootID = "\n" }},
		{"window", func(r *Record) { r.Last = r.First.Add(-time.Millisecond) }},
		{"count", func(r *Record) { r.Count = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := rec
			d := *r.DNS
			r.DNS = &d
			tc.mutate(&r)
			if ValidRecord(r) {
				t.Fatalf("invalid DNS audit record accepted: %+v", r)
			}
		})
	}
	before := s.Snapshot()
	s.Loss("domain_set_full", rec.Count, now)
	if _, err := s.Put(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	page, err := s.Query(t.Context(), sandbox, "", 25)
	if err != nil || len(page.Records) != 1 || page.Records[0].DNS == nil || *page.Records[0].DNS != *rec.DNS || !ValidRecord(page.Records[0]) {
		t.Fatalf("DNS window did not survive storage: %+v %v", page, err)
	}
	if c := page.Counters; c.DomainSetFull != rec.Count || c.Unknown != before.Unknown ||
		len(c.Intervals) != len(before.Intervals) || !ValidCounters(c) ||
		!strings.Contains(RenderMetrics(c), "sandbox_node_egress_domain_set_full_refusals_total 3\n") {
		t.Fatalf("capacity refusal hid exact counts or metric: %+v", c)
	}
	err = s.Close()
	s = nil
	if err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Snapshot().DomainSetFull; got != rec.Count {
		t.Fatalf("capacity refusal counter lost on restart: %d", got)
	}
}
