package cli

import (
	"strings"
	"testing"
)

func TestEgressAuditPath(t *testing.T) {
	path, err := egressAuditPath([]string{"sandbox-a", "--limit", "100", "--cursor", "a.b"})
	if err != nil || path != "/v1/diagnostics/sandboxes/sandbox-a/egress?cursor=a.b&limit=100" {
		t.Fatal(path, err)
	}
	for _, args := range [][]string{nil, {"--sandbox", "sandbox-a", "--limit", "20"}, {"../foreign"}, {"sandbox-a", "--limit", "101"}, {"sandbox-a", "--limit", "0"}, {"sandbox-a", "--cursor", strings.Repeat("x", 2049)}, {"sandbox-a", "extra"}} {
		if _, err := egressAuditPath(args); err == nil {
			t.Fatal("accepted invalid audit arguments")
		}
	}
	if _, err := egressAuditPath([]string{"--sandbox", "sandbox-a", "--limit", "20"}); err == nil || !strings.Contains(errorHint(err), "usage: cellglen egress audit SID") {
		t.Fatalf("expected usage hint for leading flag, got %v", err)
	}
}
