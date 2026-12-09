package nodeagent

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/worker"
)

func restartDiagnosticService(t *testing.T, h *harness) Service {
	t.Helper()
	remote := h.server != nil
	h.stop()
	if remote {
		h.start()
		return h.client
	}
	service, err := NewLocal(h.cfg, h.engine, h.resources)
	mustOK(t, err)
	h.agent = service.(*Agent)
	return service
}

type diagnosticBlockedProvision struct {
	worker.Engine
	entered, release chan struct{}
}

func (e *diagnosticBlockedProvision) Provision(_ context.Context, instance core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	close(e.entered)
	// Model an in-flight external call that has not yet acknowledged cancellation.
	// Its eventual result is still produced by the existing stateful native double.
	<-e.release
	return e.Engine.Provision(context.Background(), instance, storage)
}

func TestDiagnosticsBacklogFindsRealUnsettledFactsBeyondCompletedHistory(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, service Service) {
		ctx := context.Background()
		for range 30 {
			instance, err := service.Create(ctx, h.request())
			mustOK(t, err)
			mustOK(t, service.Remove(ctx, instance.ID))
		}
		unknown, err := service.Create(ctx, h.request())
		mustOK(t, err)
		// Readiness reproof, not a diagnostic mutation, degrades the binding
		// while preserving the already completed original create operation.
		h.engine.mu.Lock()
		credentials := h.engine.storage.CredentialsFile
		h.engine.storage.CredentialsFile = diagnosticCanary
		h.engine.mu.Unlock()
		service = restartDiagnosticService(t, h)
		h.engine.mu.Lock()
		h.engine.storage.CredentialsFile = credentials
		h.engine.mu.Unlock()
		deleting, err := service.Create(ctx, h.request())
		mustOK(t, err)
		h.engine.mu.Lock()
		h.engine.removeErr = true
		h.engine.mu.Unlock()
		if err = service.Remove(ctx, deleting.ID); err == nil {
			t.Fatal("fixture did not retain a failed/unsettled removal")
		}
		h.engine.mu.Lock()
		h.engine.removeErr = false
		h.engine.mu.Unlock()
		blocked := &diagnosticBlockedProvision{Engine: h.engine, entered: make(chan struct{}), release: make(chan struct{})}
		h.agent.engine = blocked
		request := h.request()
		done := make(chan struct{})
		go func() {
			service.Create(ctx, request)
			close(done)
		}()
		defer func() { close(blocked.release); <-done }()
		select {
		case <-blocked.entered:
		case <-time.After(time.Second):
			t.Fatal("fixture did not enter the native startup seam")
		}
		if err = service.Remove(ctx, request.ID); err == nil {
			t.Fatal("active startup did not queue a durable cancellation")
		}
		var originalPhase string
		mustOK(t, h.agent.journal.db.QueryRow("SELECT phase FROM operations WHERE key=?", "create:"+unknown.ID).Scan(&originalPhase))
		if originalPhase != "done" {
			t.Fatal("unknown-binding fixture lost its completed original operation")
		}
		guard := &diagnosticEngineGuard{Engine: h.engine}
		h.agent.engine = guard
		_, err = h.agent.journal.db.Exec("PRAGMA query_only=ON")
		mustOK(t, err)
		defer func() { h.agent.journal.db.Exec("PRAGMA query_only=OFF") }()
		before, admission := diagnosticChanges(t, h), diagnosticAdmission(t, h.agent)
		type fact struct{ source, key string }
		expected := map[fact]string{
			{"bindings", unknown.ID}:                unknown.ID,
			{"bindings", deleting.ID}:               deleting.ID,
			{"bindings", request.ID}:                request.ID,
			{"cancellations", request.ID}:           request.ID,
			{"operations", "remove:" + deleting.ID}: deleting.ID,
			{"operations", "create:" + request.ID}:  request.ID,
		}
		got := make(map[fact]string)
		subjects := make(map[string]bool)
		query := diagnostics.Query{Kind: "backlog", Limit: 2}
		pages := 0
		firstCursor := ""
		for {
			n, err := service.(DiagnosticService).Diagnostics(ctx, query)
			mustOK(t, err)
			diagnosticBody(t, n)
			pages++
			if n.Availability != "available" || len(n.Operations) != 0 || len(n.Backlog) == 0 || len(n.Backlog) > query.Limit {
				t.Fatal("unsettled facts were hidden by completed operation history")
			}
			for _, item := range n.Backlog {
				key := fact{item.Source, item.Key}
				if _, duplicate := got[key]; duplicate {
					t.Fatal("backlog pagination repeated a durable source fact")
				}
				got[key], subjects[item.SubjectID] = item.SubjectID, true
				if item.Source == "bindings" && item.Key == unknown.ID && (item.Phase != "unknown" || item.State != "unknown") {
					t.Fatal("binding uncertainty was inferred only from pending operations")
				}
				if item.Source == "bindings" && (item.Owner == nil || *item.Owner != h.agent.owner(1)) {
					t.Fatal("recorded backlog binding owner was lost or invented")
				}
				if item.Source == "cancellations" && (item.Phase != "queued" || item.State != "queued") {
					t.Fatal("durable queued cancellation was not discoverable")
				}
			}
			if !n.Truncated {
				break
			}
			if n.NextCursor == "" || len(n.NextCursor) > diagnostics.MaxCursorBytes || n.NextCursor == query.Cursor || pages > len(expected) {
				t.Fatal("backlog continuation made no bounded forward progress")
			}
			if firstCursor == "" {
				firstCursor = n.NextCursor
			}
			query.Cursor = n.NextCursor
		}
		if !reflect.DeepEqual(got, expected) || len(subjects) != 3 || len(got) != 6 || pages != 3 {
			t.Fatal("backlog confused source facts with subjects or lost an unsettled family")
		}
		for _, bad := range []diagnostics.Query{
			{Kind: "operations", Cursor: firstCursor},
			{Kind: "backlog", Cursor: firstCursor + "x"},
			{Kind: "backlog", Cursor: h.agent.diagnosticCursorFor(query, h.agent.owner(7), "bindings", unknown.ID)},
			{Kind: "backlog", Cursor: h.agent.diagnosticCursorFor(query, h.agent.owner(1), "future-source", unknown.ID)},
			{Kind: "backlog", Key: "mixed"},
			{Kind: "backlog", SandboxID: unknown.ID},
		} {
			if _, err := service.(DiagnosticService).Diagnostics(ctx, bad); err == nil {
				t.Fatal("backlog cursor/filter/source binding was not enforced")
			}
		}
		if diagnosticChanges(t, h) != before || !bytes.Equal(admission, diagnosticAdmission(t, h.agent)) || guard.calls.Load() != 0 {
			t.Fatal("backlog read retried native work or changed execution/cancellation authority")
		}
	})
}

func TestDiagnosticsBacklogBoundsEscapedBytesCountsAndEmptyObservation(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, service Service) {
		reader := service.(DiagnosticService)
		empty, err := reader.Diagnostics(context.Background(), diagnostics.Query{Kind: "backlog"})
		mustOK(t, err)
		if empty.Backlog == nil || len(empty.Backlog) != 0 || empty.Availability != "available" || empty.Truncated {
			t.Fatal("empty complete backlog was not explicit")
		}
		subject := h.request().ID
		tx, err := h.agent.journal.db.Begin()
		mustOK(t, err)
		for i := range 125 {
			key := fmt.Sprintf("create:%03d", i) + strings.Repeat("<>&\x01", 60)
			_, err = tx.Exec("INSERT INTO operations VALUES(?,?,?,?,?)", key, subject, "fixture", `{"pending":true,"code":"operation_pending","instance":{"accessToken":"`+diagnosticCanary+`"}}`, "pending")
			mustOK(t, err)
		}
		mustOK(t, tx.Commit())
		_, err = h.agent.journal.db.Exec("PRAGMA query_only=ON")
		mustOK(t, err)
		before := diagnosticChanges(t, h)
		page, err := reader.Diagnostics(context.Background(), diagnostics.Query{Kind: "backlog"})
		mustOK(t, err)
		if len(page.Backlog) != diagnostics.DefaultLimit || !page.Truncated {
			t.Fatal("backlog default count bound was not applied")
		}
		query := diagnostics.Query{Kind: "backlog", Limit: diagnostics.MaxLimit}
		got := make(map[string]bool)
		for pages := 0; ; pages++ {
			n, err := reader.Diagnostics(context.Background(), query)
			mustOK(t, err)
			diagnosticBody(t, n)
			if len(n.Backlog) == 0 || len(n.Backlog) > query.Limit || pages > 125 || pages == 0 && len(n.Backlog) == diagnostics.MaxLimit {
				t.Fatal("backlog escaped-byte/count bound or bounded progress failed")
			}
			for _, item := range n.Backlog {
				if item.Source != "operations" || item.SubjectID != subject || got[item.Key] {
					t.Fatal("backlog source/key pagination lost identity or repeated a row")
				}
				got[item.Key] = true
			}
			if !n.Truncated {
				break
			}
			if n.NextCursor == "" || n.NextCursor == query.Cursor || len(n.NextCursor) > diagnostics.MaxCursorBytes {
				t.Fatal("backlog byte-limited continuation is not bounded")
			}
			query.Cursor = n.NextCursor
		}
		if len(got) != 125 || diagnosticChanges(t, h) != before {
			t.Fatal("backlog bounded traversal lost rows or mutated authority")
		}
	})
}

func TestDiagnosticsPendingSuspensionRetainsBoundedReadOnlyFacts(t *testing.T) {
	for _, kind := range []string{"pause", "hibernate", "resume"} {
		t.Run(kind, func(t *testing.T) {
			suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, service Service, _ bool) {
				ctx := context.Background()
				instance, err := service.Create(ctx, h.request())
				mustOK(t, err)
				ext := service.(SuspensionService)
				switch kind {
				case "pause":
					e.losePause = true
					_, err = ext.Suspend(ctx, instance.ID, "resident", "pending")
				case "hibernate":
					e.loseCapture = true
					_, err = ext.Suspend(ctx, instance.ID, "hibernate", "pending")
				case "resume":
					_, err = ext.Suspend(ctx, instance.ID, "hibernate", "sleep")
					mustOK(t, err)
					e.loseRestore = true
					_, err = ext.Resume(ctx, instance.ID, "pending")
				}
				if err == nil {
					t.Fatal("fixture did not retain a missing suspension ACK")
				}
				key := kind + ":" + instance.ID + ":pending"
				guard := &diagnosticEngineGuard{Engine: e}
				h.agent.engine = guard
				_, err = h.agent.journal.db.Exec("PRAGMA query_only=ON")
				mustOK(t, err)
				before, admission := diagnosticChanges(t, h), diagnosticAdmission(t, h.agent)
				reader := service.(DiagnosticService)
				n, err := reader.Diagnostics(ctx, diagnostics.Query{Kind: "operation", Key: key})
				mustOK(t, err)
				diagnosticBody(t, n)
				// Recorded native-start metadata cannot settle a missing ACK or
				// establish cleanup; only the pending, unknown outcome is known.
				if n.Availability != "available" || len(n.Operations) != 1 || n.Operations[0].Kind != kind || n.Operations[0].Phase != "pending" || n.Operations[0].State != "unknown" || n.Operations[0].ReasonCode != "operation_pending" || n.Operations[0].CleanupComplete != nil {
					t.Fatal("pending suspension was discarded, completed or given unestablished cleanup proof")
				}
				n, err = reader.Diagnostics(ctx, diagnostics.Query{Kind: "sandbox", SandboxID: instance.ID, Limit: 1})
				mustOK(t, err)
				diagnosticBody(t, n)
				if n.Availability != "available" || n.ReasonCode != "" || n.Sandbox == nil || n.Sandbox.Phase != "suspension-pending" || n.Sandbox.State != "unknown" || len(n.Operations) != 1 {
					t.Fatal("pending suspension binding claimed running, absence or corruption")
				}
				query := diagnostics.Query{Kind: "backlog", Limit: 1}
				seen := make(map[string]bool)
				bindingFound, operationFound, captureCustodyFound, complete := false, false, false, false
				for range diagnostics.MaxLimit {
					n, err = reader.Diagnostics(ctx, query)
					mustOK(t, err)
					diagnosticBody(t, n)
					if n.Availability != "available" || len(n.Backlog) != 1 {
						t.Fatal("pending suspension facts were not retained within the entry bound")
					}
					item := n.Backlog[0]
					fact := item.Source + ":" + item.Key
					if seen[fact] {
						t.Fatal("pending suspension backlog repeated a durable source fact")
					}
					seen[fact] = true
					switch {
					case item.Source == "bindings" && item.Key == instance.ID:
						if item.Kind != "instance" || item.SubjectID != instance.ID || item.State != "unknown" || item.Phase != "suspension-pending" || item.ReasonCode != "" || item.Owner == nil || *item.Owner != instance.Owner {
							t.Fatal("pending suspension binding was hidden or given a fabricated reason")
						}
						bindingFound = true
					case item.Source == "bindings" && item.Kind == "snapshot":
						// Capture admission retains separate artifact custody.
						// Its key and ordering are not the instance's identity.
						if item.SubjectID != item.Key || item.Phase != "starting" || item.State != "starting" || item.ReasonCode != "" || item.Owner == nil || *item.Owner != instance.Owner {
							t.Fatal("uncompleted capture custody was lost or claimed complete")
						}
						captureCustodyFound = true
					case item.Source == "operations" && item.Key == key:
						if item.SubjectID != instance.ID || item.Kind != kind || item.State != "unknown" || item.Phase != "pending" || item.ReasonCode != "operation_pending" {
							t.Fatal("pending suspension operation lost its typed identity or uncertainty")
						}
						operationFound = true
					}
					if !n.Truncated {
						if n.NextCursor != "" {
							t.Fatal("complete pending suspension backlog retained a continuation")
						}
						complete = true
						break
					}
					if n.NextCursor == "" || n.NextCursor == query.Cursor || len(n.NextCursor) > diagnostics.MaxCursorBytes {
						t.Fatal("pending suspension backlog did not make bounded forward progress")
					}
					query.Cursor = n.NextCursor
				}
				if !complete || !bindingFound || !operationFound || kind == "hibernate" && !captureCustodyFound {
					t.Fatal("pending suspension traversal lost instance, operation or accepted capture custody")
				}
				if diagnosticChanges(t, h) != before || !bytes.Equal(admission, diagnosticAdmission(t, h.agent)) || guard.calls.Load() != 0 {
					t.Fatal("pending suspension observation replayed work, proved or mutated authority")
				}
			})
		})
	}
}

func TestDiagnosticsSuspensionUnknownRetainsBindingAndHistoricalOperation(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, service Service, local bool) {
		ctx := context.Background()
		instance, err := service.Create(ctx, h.request())
		mustOK(t, err)
		_, err = service.(SuspensionService).Suspend(ctx, instance.ID, "resident", "sleep")
		mustOK(t, err)
		h.stop()
		// Startup cannot re-establish the acknowledged pause. It retains custody
		// without rewriting completed history or inventing a failed-proof reason.
		e.pauseACK[instance.ID] = false
		service = startSuspensionHarness(t, h, e, local)
		guard := &diagnosticEngineGuard{Engine: e}
		h.agent.engine = guard
		_, err = h.agent.journal.db.Exec("PRAGMA query_only=ON")
		mustOK(t, err)
		before, admission := diagnosticChanges(t, h), diagnosticAdmission(t, h.agent)
		reader := service.(DiagnosticService)
		n, err := reader.Diagnostics(ctx, diagnostics.Query{Kind: "sandbox", SandboxID: instance.ID})
		mustOK(t, err)
		diagnosticBody(t, n)
		if n.Availability != "available" || n.ReasonCode != "" || n.Sandbox == nil || n.Sandbox.Phase != "suspension-unknown" || n.Sandbox.State != "unknown" {
			t.Fatal("retained suspension uncertainty became running or a fabricated proof failure")
		}
		n, err = reader.Diagnostics(ctx, diagnostics.Query{Kind: "operation", Key: "pause:" + instance.ID + ":sleep"})
		mustOK(t, err)
		diagnosticBody(t, n)
		if n.Availability != "available" || len(n.Operations) != 1 || n.Operations[0].Kind != "pause" || n.Operations[0].Phase != "done" || n.Operations[0].State != "succeeded" || n.Operations[0].ReasonCode != "" || n.Operations[0].NativeStarted != nil || n.Operations[0].CleanupComplete != nil {
			t.Fatal("observation rewrote historical completion as current readiness or invented evidence")
		}
		n, err = reader.Diagnostics(ctx, diagnostics.Query{Kind: "backlog", Limit: 1})
		mustOK(t, err)
		diagnosticBody(t, n)
		if n.Availability != "available" || len(n.Backlog) != 1 || n.Backlog[0].Source != "bindings" || n.Backlog[0].Key != instance.ID || n.Backlog[0].Phase != "suspension-unknown" || n.Backlog[0].State != "unknown" || n.Backlog[0].ReasonCode != "" || n.Truncated || n.NextCursor != "" {
			t.Fatal("unknown suspension custody was hidden behind completed operation history")
		}
		if diagnosticChanges(t, h) != before || !bytes.Equal(admission, diagnosticAdmission(t, h.agent)) || guard.calls.Load() != 0 {
			t.Fatal("unknown suspension observation retried proof or changed authority")
		}
	})
}
