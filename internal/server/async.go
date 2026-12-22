package server

import (
	"context"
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
	// Instance is a non-parking owner read. Metering must not reserve one
	// of the bounded WaitReady slots needed by connect and guest traffic.
	// The guest lease starts afresh at ready, not at submission.
	owner := i.Owner
	s.meterMu.Lock()
	defer s.meterMu.Unlock()
	if s.wakeBaseCtx.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(s.wakeBaseCtx, time.Duration(s.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	s.metering.Go(func() {
		defer cancel()
		delay := 25 * time.Millisecond
		timer := time.NewTimer(delay)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			current, err := node.service.Instance(ctx, event.SandboxID)
			if err != nil || current.ID != event.SandboxID || current.Owner != owner {
				return
			}
			switch current.State {
			case "running":
				s.eventSink.Emit(event)
				return
			case "queued", "starting":
				delay = min(2*delay, 250*time.Millisecond)
				timer.Reset(delay)
			default:
				return
			}
		}
	})
}
