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
	for _, args := range [][]string{nil, {"../foreign"}, {"sandbox-a", "--limit", "101"}, {"sandbox-a", "--limit", "0"}, {"sandbox-a", "--cursor", strings.Repeat("x", 2049)}, {"sandbox-a", "extra"}} {
		if _, err := egressAuditPath(args); err == nil {
			t.Fatal("accepted invalid audit arguments")
		}
	}
}
