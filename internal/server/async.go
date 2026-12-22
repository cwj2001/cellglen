package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
)

func prefersAsync(r *http.Request) bool {
	for _, value := range r.Header.Values("Prefer") {
		for preference := range strings.SplitSeq(value, ",") {
			name, _, _ := strings.Cut(preference, ";")
			if strings.EqualFold(strings.TrimSpace(name), "respond-async") {
				return true
			}
		}
	}
	return false
}

func asyncRequested(r *http.Request) bool {
	return prefersAsync(r) || r.URL.RawQuery != "" && r.URL.Query().Get("async") == "true"
}

func acceptedHeaders(w http.ResponseWriter, r *http.Request, location string) {
	if location != "" {
		w.Header().Set("Location", location)
	}
	w.Header().Set("Retry-After", "1")
	if prefersAsync(r) {
		w.Header().Set("Preference-Applied", "respond-async")
	}
}

// Admission supplies credentials and provisional times, never a fabricated
// envd version. The node publishes its canonical lease and version at ready.
func (s *sandboxGateway) writeCreateResponse(w http.ResponseWriter, r *http.Request, i core.Instance, operationKey string) {
	if asyncRequested(r) {
		result := s.details(i)
		result["envdAccessToken"] = i.AccessToken
		acceptedHeaders(w, r, "/v2/sandboxes/"+i.ID)
		s.meterCreate(&i, true)
		writeJSON(w, http.StatusAccepted, result)
		return
	}
	if s.writeDescriptor(w, http.StatusCreated, i, false, operationKey) {
		s.meterCreate(&i, false)
	}
}

func (s *sandboxGateway) sharesEventSink(node *executionNode) bool {
	local, ok := node.service.(*nodeagent.Agent)
	return ok && local.EventSink() == s.eventSink
}

// Cached HTTP replays never enter here. An embedded agent publishes creation
// at its ready commit, including for synchronous creates and snapshot restores.
func (s *sandboxGateway) meterCreate(i *core.Instance, async bool) {
	if s.eventSink == nil {
		return
	}
	event := observability.RuntimeEvent{
		SandboxID: i.ID, NodeID: i.Owner.NodeID, TemplateID: i.TemplateID,
		Resources: observability.ResourceCounters{VCPUs: i.CPUCount, MemoryMB: i.MemoryMB, DiskMB: i.DiskSizeMB},
	}
	if async {
		event.Type = observability.EventSandboxAccepted
		s.eventSink.Emit(event)
	}
	node, err := s.router.resolve(i.ID)
	if err == nil && s.sharesEventSink(node) {
		return
	}
	event.Type = observability.EventSandboxCreated
	if !async || i.State == "running" {
		s.eventSink.Emit(event)
		return
	}
	if err != nil || node.info.Owner != i.Owner {
		return
	}
	waiter, ok := node.service.(interface {
		WaitReady(context.Context, string) (core.Instance, error)
	})
	if !ok {
		return
	}
	// A remote agent has its own event destination. Observe its authoritative
	// readiness, independent of HTTP disconnects or a subsequent connect.
	owner, expires := i.Owner, i.ExpiresAt
	s.meterMu.Lock()
	defer s.meterMu.Unlock()
	if s.wakeBaseCtx.Err() != nil {
		return
	}
	s.metering.Go(func() {
		ctx, cancel := context.WithDeadline(s.wakeBaseCtx, expires)
		defer cancel()
		for {
			ready, err := waiter.WaitReady(ctx, event.SandboxID)
			if err == nil && ready.ID == event.SandboxID && ready.Owner == owner && ready.State == "running" {
				s.eventSink.Emit(event)
				return
			}
			// The node bounds individual waits more tightly than long boots.
			var refusal *nodeagent.Error
			if !errors.As(err, &refusal) || refusal.Code != "startup_wait_unavailable" {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	})
}
