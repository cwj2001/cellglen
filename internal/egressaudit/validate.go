package egressaudit

import (
	"encoding/hex"
	"regexp"
)

var (
	safeIdentity     = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9_.:/-]{0,255}$`)
	safeBrokerRuleID = regexp.MustCompile(`^broker:[a-z0-9][a-z0-9_-]{0,63}$`)
	safeBrokerHost   = regexp.MustCompile(`^[a-z0-9.-]{0,253}$`)
	safeBrokerMethod = regexp.MustCompile(`^[A-Z]{0,16}$`)
	safeBrokerReason = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	safeDNSName      = regexp.MustCompile(`^[a-z0-9._-]{0,253}$`)
)

func validBrokerObservation(b *BrokerObservation) bool {
	if b == nil {
		return false
	}
	if !safeBrokerHost.MatchString(b.Host) || !safeBrokerMethod.MatchString(b.Method) || !safeBrokerReason.MatchString(b.Reason) {
		return false
	}
	if b.Status != 0 && (b.Status < 100 || b.Status > 599) {
		return false
	}
	return true
}

func validDNSObservation(d *DNSObservation) bool {
	if d == nil || !safeDNSName.MatchString(d.QName) {
		return false
	}
	switch d.QType {
	case "A", "AAAA", "OTHER", "INVALID":
	default:
		return false
	}
	switch d.Reason {
	case "domain_not_permitted", "domain_denied", "unsupported_qtype", "protected_destination",
		"broker_unprovisioned", "domain_set_full", "unauthorized", "malformed_query":
		return true
	default:
		return false
	}
}

func digest(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
func ValidRecord(r Record) bool {
	if !safeIdentity.MatchString(r.SandboxID) || !safeIdentity.MatchString(r.Owner) || !safeIdentity.MatchString(r.Birth) || !safeIdentity.MatchString(r.BootID) || !safeIdentity.MatchString(r.Epoch) || !digest(r.PolicyDigest) || r.Slot < 1 || r.Slot > 32767 || r.Generation == 0 || r.Generation > 65535 || r.First.IsZero() || r.Last.Before(r.First) || r.Count == 0 {
		return false
	}
	if r.Kind == "dns_refused_window" {
		p := r.Packet
		return r.Class == "dns" && r.Verdict == "deny" && r.RuleID == "dns:refused" && r.Broker == nil &&
			validDNSObservation(r.DNS) && p.Family == 4 && (p.Protocol == "udp" || p.Protocol == "tcp") &&
			p.Ports != nil && p.Ports.Destination == 53 && p.TupleUnavailable == ""
	}
	if r.DNS != nil {
		return false
	}
	if r.Kind == "broker_request" {
		if r.Class != "broker" || (r.Verdict != "allow" && r.Verdict != "deny") || !safeBrokerRuleID.MatchString(r.RuleID) || !validBrokerObservation(r.Broker) {
			return false
		}
	} else {
		if r.Broker != nil {
			return false
		}
		if r.Verdict == "deny" {
			if r.Kind != "denied_attempt_window" || r.Class != "deny" || r.RuleID != "terminal-deny" {
				return false
			}
		} else if r.Verdict == "allow" {
			if r.Kind != "allowed_flow" || !digest(r.RuleID) || (r.Class != "workload" && r.Class != "dns" && r.Class != "infrastructure" && r.Class != "broker") {
				return false
			}
		} else {
			return false
		}
	}
	p := r.Packet
	if p.Family != 4 && p.Family != 6 {
		return false
	}
	if p.Protocol != "tcp" && p.Protocol != "udp" && p.Protocol != "other" {
		return false
	}
	switch p.TupleUnavailable {
	case "":
		return p.SourceIP.IsValid() && p.DestinationIP.IsValid() && p.Ports != nil
	case "ipv4_header", "ipv6_header", "noninitial_fragment", "unsupported_jumbogram", "extension_limit", "unsupported_transport", "truncated_extension", "truncated_transport":
		return p.Ports == nil
	default:
		return false
	}
}
func ValidCounters(c Counters) bool {
	if len(c.Intervals) > 64 {
		return false
	}
	for _, v := range c.Intervals {
		if v.LostCountKnown || v.Since.IsZero() || !safeIdentity.MatchString(v.Epoch) {
			return false
		}
		switch v.Reason {
		case "restart", "attach", "detach", "unknown", "dedup_uncertain", "counter_busy", "counter_unavailable", "counter_discontinuity", "persistence_unavailable":
		default:
			return false
		}
	}
	return true
}
