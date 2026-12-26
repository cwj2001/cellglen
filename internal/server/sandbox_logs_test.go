package server

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/diagnostics"
)

func TestSandboxLogsAuthenticatedAndBounded(t *testing.T) {
	f := newControllerHTTPFixture(t)
	id := f.create(201)["sandboxID"].(string)
	instance, err := f.app.owned(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	probe := installDiagnosticProbe(t, f, instance.Owner.NodeID)
	base := "/sandboxes/" + id + "/logs"
	diagnosticHTTP(t, f, base, "", 401)
	for _, suffix := range []string{"?limit=101", "?limit=0", "?limit=1&limit=2", "?since=-1", "?since=bad", "?cursor=abcd"} {
		diagnosticHTTP(t, f, "/v2"+base+suffix, f.key, 400)
	}
	if probe.calls.Load() != 0 {
		t.Fatal("invalid query reached node")
	}
	for _, path := range []string{base + "?limit=1&since=0", "/v2" + base + "?since=2026-01-01T00:00:00Z"} {
		raw, _ := diagnosticHTTP(t, f, path, f.key, 200)
		var logs diagnostics.SandboxLogs
		if json.Unmarshal(raw, &logs) != nil || logs.SandboxID != id || logs.State != "running" || logs.Exit != nil || logs.SerialTail == nil {
			t.Fatalf("unexpected log response %s", raw)
		}
	}
	probe.mutate = func(q diagnostics.Query, n *diagnostics.Node) {
		n.Logs.SerialAt = time.Now().UTC()
		n.Logs.SerialTail = []string{"TOKEN=private"}
	}
	diagnosticHTTP(t, f, base, f.key, 503)
}
