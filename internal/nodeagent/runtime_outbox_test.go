package nodeagent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/observability"
)

func TestRuntimePolicyDurableOutboxHandoff(t *testing.T) {
	const pending = "unacknowledged"
	type batch struct {
		Events []observability.RuntimeEvent `json:"events"`
		outbox string
	}
	blocked, release := context.WithCancel(t.Context())
	defer release()
	collector := func(hold bool) (string, <-chan batch) {
		received := make(chan batch, 16)
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b := batch{outbox: r.Header.Get("X-CellGlen-Outbox-Batch")}
			if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			select {
			case received <- b:
			case <-r.Context().Done():
				return
			}
			if hold && slices.ContainsFunc(b.Events, func(ev observability.RuntimeEvent) bool { return ev.SandboxID == pending }) {
				select {
				case <-blocked.Done():
					w.WriteHeader(http.StatusServiceUnavailable)
				case <-r.Context().Done():
				}
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(s.Close)
		return s.URL, received
	}
	original, before := collector(true)
	replacement, after := collector(false)
	h := streamHarness(t)
	h.cfg.EventSink = &EventSinkConfig{HTTPEndpoint: original, OutboxDir: filepath.Join(t.TempDir(), "outbox")}
	h.start()
	a := h.agent
	emit := func(sandbox string) {
		t.Helper()
		if sink := a.EventSink(); sink == nil || !sink.Emit(observability.RuntimeEvent{Type: observability.EventSandboxCreated, SandboxID: sandbox}) {
			t.Fatalf("event sink did not admit %q", sandbox)
		}
	}
	waitEvent := func(requests <-chan batch, sandbox string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		for {
			select {
			case b := <-requests:
				for _, event := range b.Events {
					if event.SandboxID == sandbox {
						if event.EventID == "" || b.outbox == "" {
							t.Fatalf("event %q did not pass through durable replay", sandbox)
						}
						return event.EventID
					}
				}
			case <-ctx.Done():
				t.Fatalf("collector did not receive %q", sandbox)
				return ""
			}
		}
	}
	p := runtimeRevision(a, 1)
	p.Observability = &controlstreams.ObservabilityPolicy{EventSink: json.RawMessage(`{"queueSize":16,"batchSize":1}`)}
	mustOK(t, h.client.ApplyStreamPolicy(t.Context(), p))
	emit("after-tuning")
	waitEvent(before, "after-tuning")

	p.Revision++
	p.Observability.EventSink = json.RawMessage(fmt.Sprintf(`{"httpEndpoint":%q,"batchSize":1}`, replacement))
	// An unsafe temp entry blocks SaveLKG after the replacement has prepared.
	blockLKG := filepath.Join(a.cfg.LKGDir, "."+policyFile+".tmp")
	mustOK(t, os.Mkdir(blockLKG, 0700))
	if err := a.applyStreamPolicy(p); err == nil || err.Error() != "lkg_unavailable" {
		t.Fatalf("expected SaveLKG to abort the prepared replacement, got %v", err)
	}
	mustOK(t, os.Remove(blockLKG))
	emit("after-rollback")
	waitEvent(before, "after-rollback")

	emit(pending)
	id := waitEvent(before, pending)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	mustOK(t, h.client.ApplyStreamPolicy(ctx, p))
	release() // Never acknowledge this event at the old destination.
	if got := waitEvent(after, pending); got != id {
		t.Fatalf("replay changed event ID: got %q, want %q", got, id)
	}
	emit("after-handoff")
	waitEvent(after, "after-handoff")

	p.Revision++
	p.Observability.EventSink = json.RawMessage(`null`)
	mustOK(t, h.client.ApplyStreamPolicy(t.Context(), p))
	if a.EventSink() != nil {
		t.Fatal("explicit null did not disable the event sink")
	}
	p.Revision++
	p.Observability.EventSink = json.RawMessage(`{"batchSize":1}`)
	mustOK(t, h.client.ApplyStreamPolicy(t.Context(), p))
	emit("after-reenable")
	waitEvent(before, "after-reenable")

	local := a.cfg
	local.EventSink = &EventSinkConfig{HTTPEndpoint: replacement, OutboxDir: a.cfg.EventSink.OutboxDir,
		QueueSize: 32, BatchSize: 1, FlushIntervalMs: 60000}
	mustOK(t, a.ReloadLocalPolicy(local))
	emit("after-local-reload")
	waitEvent(after, "after-local-reload")
}

func TestReloadLocalPolicyPinsOutboxDir(t *testing.T) {
	for _, tc := range []struct {
		name, startup, reload string
	}{
		{"add", "", "new"},
		{"replace", "original", "new"},
		{"clear while using HTTP", "original", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := streamHarness(t)
			base := t.TempDir()
			dir := func(name string) string {
				if name == "" {
					return ""
				}
				return filepath.Join(base, name)
			}
			h.cfg.EventSink = &EventSinkConfig{HTTPEndpoint: "https://events.example.test", OutboxDir: dir(tc.startup)}
			h.start()
			next := h.cfg
			sink := *next.EventSink
			sink.OutboxDir = dir(tc.reload)
			next.EventSink = &sink
			if err := h.agent.ReloadLocalPolicy(next); err == nil || !strings.Contains(err.Error(), "pinned eventSink outboxDir") {
				t.Fatalf("SIGHUP must reject changing the startup outbox directory: %v", err)
			}
		})
	}
}
