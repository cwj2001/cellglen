package firecracker

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress/nflog"
)

func TestOpenAuditExposesOnlyBoundedFixedHelperReasonCodes(t *testing.T) {
	for _, tc := range []struct{ name, stderr, want string }{
		{"ceiling", "egress_restore_incompatible\n", "egress_restore_incompatible"},
		{"receipt", "network policy receipt missing or incompatible\n", "network_policy_receipt_invalid"},
		{"namespace", "network namespace identity mismatch\n", "network_namespace_mismatch"},
		{"enforcement", "installed network policy mismatch\n", "network_enforcement_mismatch"},
		{"reader", "audit reader already attached\n", "audit_reader_already_attached"},
		{"private", "PRIVATE_TOKEN=do-not-print; endpoint=private.example\n", ""},
		{"mixed", "egress_restore_incompatible\nPRIVATE_TOKEN=do-not-print\n", ""},
		{"overflow", strings.Repeat("x", 4096) + "egress_restore_incompatible\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\nprintf '%s' \"$AUDIT_HELPER_ERROR\" >&2\nexit 1\n"), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
			t.Setenv("AUDIT_HELPER_ERROR", tc.stderr)
			stream, err := OpenAudit(context.Background(), filepath.Join(bin, "helper"), "", "owned", 1, policyReceipt(t))
			if err == nil {
				stream.Close()
				t.Fatal("refused helper unexpectedly attached")
			}
			if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("fixed helper reason disappeared: %v", err)
			}
			integrity := tc.want != "" && tc.want != "audit_reader_already_attached"
			if errors.Is(err, ErrNetworkIntegrity) != integrity {
				t.Fatalf("reader availability and native integrity were conflated: %v", err)
			}
			if strings.Contains(err.Error(), "PRIVATE_TOKEN") || strings.Contains(err.Error(), "private.example") || len(err.Error()) > 160 {
				t.Fatalf("private/unbounded helper stderr escaped: %v", err)
			}
			if tc.want == "" && strings.Contains(err.Error(), "egress_restore_incompatible") {
				t.Fatalf("mixed or truncated stderr was misclassified: %v", err)
			}
		})
	}
}

func TestValidateAuditPacketAllowsBrokerClass(t *testing.T) {
	msg := AuditMessage{
		Kind:    "packet",
		Verdict: "allow",
		Class:   "broker",
		RuleID:  strings.Repeat("a", 64),
		Packet: &nflog.Packet{
			Family:        4,
			Protocol:      "tcp",
			SourceIP:      netip.MustParseAddr("172.30.0.2"),
			DestinationIP: netip.MustParseAddr("172.30.0.1"),
			Ports:         &nflog.Ports{Source: 43210, Destination: 443},
			Generation:    2,
			Rule:          3,
		},
	}
	if err := validateAuditPacket(msg); err != nil {
		t.Fatalf("validateAuditPacket rejected valid broker allow packet: %v", err)
	}
}
