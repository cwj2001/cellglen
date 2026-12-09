package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestAuditCounterReceiptAndArguments(t *testing.T) {
	digest := strings.Repeat("a", 64)
	receipt := firecracker.NetworkReceipt{Version: 1, Birth: "slot-birth", BootID: "01234567-89ab-cdef-0123-456789abcdef", NamespaceInode: 10, NamespaceDevice: 1, Generation: 1, CompilerVersion: egress.CompilerVersion, PolicyDigest: digest, PlanDigest: digest, EnforcementDigest: digest}
	if err := auditCounterReceiptMatches(receipt, receipt); err != nil {
		t.Fatal(err)
	}
	other := receipt
	other.Generation++
	if auditCounterReceiptMatches(other, receipt) == nil {
		t.Fatal("accepted reused generation")
	}
	other = receipt
	other.Birth = "new-birth"
	if auditCounterReceiptMatches(other, receipt) == nil {
		t.Fatal("accepted reused slot")
	}
	b, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := auditCounterRequest(b); err != nil || got != receipt {
		t.Fatal("receipt decode", err)
	}
	for _, bad := range [][]byte{[]byte(`{}`), append(b, []byte(` {}`)...), []byte(strings.Repeat("x", 8193))} {
		if _, err := auditCounterRequest(bad); err == nil {
			t.Fatal("accepted malformed counter request")
		}
	}
	for _, slot := range []int{-1, 0, 32768} {
		if _, err := readAuditCounters("sandbox", slot, receipt); err == nil {
			t.Fatal("accepted invalid slot")
		}
	}
	if _, err := readAuditCounters("../foreign", 1, receipt); err == nil {
		t.Fatal("accepted invalid id")
	}
	if !helperFlagAllowed("audit-counters", "slot") || helperFlagAllowed("audit-counters", "snapshot") {
		t.Fatal("counter verb flags")
	}
}
