package nodeagent

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/phasetrace"
)

func TestAgentAuthenticatedCommandPhaseTrace(t *testing.T) {
	h, e := autoPauseHarness(t, 12000, 12005)
	startSuspensionHarness(t, h, e, false)
	call := func(q command, trace, authorized bool, category string) response {
		t.Helper()
		body, err := json.Marshal(q)
		mustOK(t, err)
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.server.URL+"/v1/commands", bytes.NewReader(body))
		mustOK(t, err)
		if authorized {
			headers(r, h.cfg.ID, h.agent.Incarnation(), h.cfg.ClusterID, 1)
		}
		if trace {
			r.Header.Set("X-CellGlen-Phase-Trace", "1")
		}
		res, err := h.client.http.Do(r)
		mustOK(t, err)
		defer res.Body.Close()
		raw := res.Header.Get("X-CellGlen-Phase-Trace-Breakdown")
		if !authorized {
			if res.StatusCode != 403 || raw != "" {
				t.Fatal("unauthorized request obtained a trace")
			}
			return response{}
		}
		var out response
		mustOK(t, json.NewDecoder(res.Body).Decode(&out))
		mustOK(t, remoteError(out))
		if !trace {
			if raw != "" {
				t.Fatal("trace emitted without opt-in")
			}
			return out
		}
		var breakdown map[string]int64
		mustOK(t, json.Unmarshal([]byte(raw), &breakdown))
		for key := range breakdown {
			if strings.HasPrefix(key, category+"/nodeagent") {
				return out
			}
		}
		t.Fatalf("missing %s span: %s", q.Operation, raw)
		return out
	}
	q := h.request()
	q.OperationID = q.ID
	create := command{Operation: "create", Key: "create:" + q.ID, Create: &q}
	call(create, true, false, "")
	call(create, true, true, phasetrace.CategoryCreate)
	call(create, false, true, "")
	call(command{Operation: "hibernate", Key: "hibernate:" + q.ID + ":sleep", ID: q.ID}, true, true, phasetrace.CategoryHibernate)
	call(command{Operation: "resume", Key: "resume:" + q.ID + ":wake", ID: q.ID}, true, true, phasetrace.CategoryRestore)
	snap, err := h.agent.Capture(t.Context(), q.ID, "fork")
	mustOK(t, err)
	fork := h.request()
	fork.OperationID = fork.ID
	call(command{Operation: "restore", Key: "restore:" + fork.ID, ID: snap.ID, Create: &fork}, true, true, phasetrace.CategoryRestore)
}
