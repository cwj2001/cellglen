package egressbroker

import (
	"strings"
	"time"
)

const (
	MaxAuditPathBytes   = 256
	MaxAuditHostBytes   = 253
	MaxAuditReasonBytes = 64
)

// AuditIdentity identifies the exact applied slot receipt observed at authorization.
type AuditIdentity struct {
	Birth        string
	ReceiptGen   uint32
	Slot         int
	BootID       string
	PolicyDigest string
}

// AuditEvent is a bounded, strictly non-secret broker observation.
// It NEVER contains secret bytes, secretFile paths, placeholder values,
// Authorization/header values, query parameters, or request/response bodies.
type AuditEvent struct {
	AuditIdentity  AuditIdentity `json:"-"`
	Timestamp      time.Time     `json:"timestamp"`
	SandboxID      string        `json:"sandboxID"`
	NodeID         string        `json:"nodeID,omitempty"`
	Generation     uint64        `json:"generation"`
	Route          string        `json:"route,omitempty"`
	RuleID         string        `json:"ruleID,omitempty"`
	Host           string        `json:"host,omitempty"`
	Port           uint16        `json:"port,omitempty"`
	Method         string        `json:"method,omitempty"`
	Path           string        `json:"path,omitempty"`
	Status         int           `json:"status,omitempty"`
	UpstreamStatus int           `json:"upstreamStatus,omitempty"`
	Verdict        string        `json:"verdict"`
	Reason         string        `json:"reason,omitempty"`
}

// SanitizeAuditPath strips any query/fragment, restricts to printable ASCII,
// and bounds length to MaxAuditPathBytes.
func SanitizeAuditPath(raw string) string {
	if idx := strings.IndexAny(raw, "?#"); idx >= 0 {
		raw = raw[:idx]
	}
	var b strings.Builder
	limit := min(len(raw), MaxAuditPathBytes)
	b.Grow(limit)
	for i := range limit {
		c := raw[i]
		if c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// SanitizeAuditHost restricts a hostname to lowercase DNS characters bounded
// to MaxAuditHostBytes so untrusted SNI/Host input can never inject log lines.
func SanitizeAuditHost(raw string) string {
	raw = strings.ToLower(strings.TrimSuffix(raw, "."))
	var b strings.Builder
	limit := min(len(raw), MaxAuditHostBytes)
	b.Grow(limit)
	for i := range limit {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func sanitizeAuditEvent(ev AuditEvent) AuditEvent {
	ev.Path = SanitizeAuditPath(ev.Path)
	ev.Host = SanitizeAuditHost(ev.Host)
	if len(ev.Method) > 16 {
		ev.Method = ev.Method[:16]
	}
	if len(ev.Route) > 64 {
		ev.Route = ev.Route[:64]
	}
	if ev.RuleID == "" {
		if ev.Route != "" {
			ev.RuleID = "broker:" + ev.Route
		} else {
			ev.RuleID = "broker:denied"
		}
	}
	if len(ev.RuleID) > 72 {
		ev.RuleID = ev.RuleID[:72]
	}
	if len(ev.Reason) > MaxAuditReasonBytes {
		ev.Reason = ev.Reason[:MaxAuditReasonBytes]
	}
	if ev.Verdict != "allow" {
		ev.Verdict = "deny"
	}
	return ev
}
