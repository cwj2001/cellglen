package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/observability"
)

// EventSinkConfig selects exactly one asynchronous event destination.
type EventSinkConfig struct {
	JSONLPath    string `json:"jsonlPath,omitempty"`
	MaxBytes     int64  `json:"maxBytes,omitempty"`
	MaxBackups   int    `json:"maxBackups,omitempty"`
	HTTPEndpoint string `json:"httpEndpoint,omitempty"`
	OutboxDir    string `json:"outboxDir,omitempty"`
	HeadersFile  string `json:"headersFile,omitempty"`
	CAFile       string `json:"caFile,omitempty"`
}

func (c *EventSinkConfig) hasHTTPExportFiles() bool {
	return c != nil && (c.HeadersFile != "" || c.CAFile != "")
}

func (c *EventSinkConfig) validate() error {
	if c == nil {
		return nil
	}
	if (c.JSONLPath == "") == (c.HTTPEndpoint == "") {
		return errors.New("eventSink requires exactly one of jsonlPath or httpEndpoint")
	}
	if c.OutboxDir != "" && (c.HTTPEndpoint == "" || strings.TrimSpace(c.OutboxDir) == "" || strings.ContainsRune(c.OutboxDir, 0)) {
		return errors.New("eventSink.outboxDir requires an HTTP endpoint and a valid directory path")
	}
	if c.MaxBytes < 0 || c.MaxBackups < 0 {
		return errors.New("eventSink maxBytes and maxBackups must be non-negative")
	}
	if c.JSONLPath != "" {
		if strings.TrimSpace(c.JSONLPath) == "" || strings.ContainsRune(c.JSONLPath, 0) {
			return errors.New("eventSink.jsonlPath must be a valid file path")
		}
		if c.hasHTTPExportFiles() {
			return errors.New("eventSink.headersFile and caFile require an HTTP endpoint")
		}
		return nil
	}
	if c.MaxBytes != 0 || c.MaxBackups != 0 {
		return errors.New("eventSink rotation requires jsonlPath")
	}
	if err := observability.ValidateHTTPExportSecurity(c.HTTPEndpoint, c.HeadersFile, c.CAFile); err != nil {
		return fmt.Errorf("eventSink: %w", err)
	}
	return nil
}

func (c *EventSinkConfig) open() (*observability.AsyncEventSink, error) {
	if c == nil {
		return nil, nil
	}
	var backend observability.Backend
	var err error
	if c.JSONLPath != "" {
		backend, err = observability.NewJSONLFileBackend(c.JSONLPath, c.MaxBytes, c.MaxBackups)
	} else {
		target, openErr := observability.OpenHTTPBatchBackend(c.HTTPEndpoint, c.HeadersFile, c.CAFile)
		if openErr != nil {
			return nil, fmt.Errorf("eventSink: %w", openErr)
		}
		backend = target
		if c.OutboxDir != "" {
			backend, err = observability.NewDurableOutboxBackend(c.OutboxDir, target)
			if err != nil {
				_ = target.Close()
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("eventSink: %w", err)
	}
	return observability.NewAsyncEventSink(backend, eventSinkOptions()), nil
}

func eventSinkOptions() observability.AsyncSinkOptions {
	return observability.AsyncSinkOptions{OnError: func(err error) {
		slog.Warn("sandbox event delivery failed", "error", err)
	}}
}

func (s *sandboxGateway) closeTelemetry() error {
	if live := s.runtime.Load(); live != nil {
		return closeReplacedTelemetry(live.otlp, nil, live.sink, nil)
	}
	var err error
	if s.otlp != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err = s.otlp.Close(ctx)
	}
	return errors.Join(err, s.closeEventSink())
}

func (s *sandboxGateway) closeEventSink() error {
	if s.eventSink == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return s.eventSink.Close(ctx)
}

func creationEvent(i *core.Instance) observability.RuntimeEvent {
	return observability.RuntimeEvent{
		Type: observability.EventSandboxCreated, SandboxID: i.ID, NodeID: i.Owner.NodeID, TemplateID: i.TemplateID,
		Resources: observability.ResourceCounters{VCPUs: i.CPUCount, MemoryMB: i.MemoryMB, DiskMB: i.DiskSizeMB},
	}
}

// EventSandboxRelocated records a committed pin transfer. RuntimeEvent has
// one ID per dimension, so each transition is encoded as source->destination.
const EventSandboxRelocated observability.EventType = "sandbox.relocated"

type eventRelocator struct {
	CheckpointRelocator
	sink func() *observability.AsyncEventSink
}

func (a eventRelocator) UpdateActivePin(ctx context.Context, update PinUpdate) error {
	if err := a.CheckpointRelocator.UpdateActivePin(ctx, update); err != nil {
		return err
	}
	if sink := a.sink(); sink != nil {
		sink.Emit(observability.RuntimeEvent{Type: EventSandboxRelocated,
			SandboxID: update.SandboxID + "->" + update.ReplacementSandboxID,
			NodeID:    update.OldNodeID + "->" + update.NewNodeID})
	}
	return nil
}

// Management handlers explicitly commit status. Preserve ResponseController
// access to the underlying writer for management input deadlines.
type operationWriter struct {
	http.ResponseWriter
	ok bool
}

func (w *operationWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *operationWriter) WriteHeader(status int) {
	w.ok = status >= 200 && status < 300
	w.ResponseWriter.WriteHeader(status)
}

func (s *sandboxGateway) measure(op observability.Operation, next http.HandlerFunc) http.HandlerFunc {
	name := string(op)
	switch op {
	case observability.OpHibernate:
		name = "pause"
	case observability.OpRestore:
		name = "resume"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		out := operationWriter{ResponseWriter: w}
		if otlp := s.currentOTLP(); otlp != nil {
			ctx, span := otlp.Start(r.Context(), name)
			r = r.WithContext(ctx)
			defer func() { span.End(out.ok) }()
		}
		next(&out, r)
		s.red.ObserveOperation(op, time.Since(start), out.ok)
	}
}

func (s *sandboxGateway) recordCapacityRejection() {
	s.red.IncRejection(string(observability.RejectCapacity))
}

func (s *sandboxGateway) rejectCapacity(w http.ResponseWriter, message string) {
	s.recordCapacityRejection()
	reject(w, http.StatusServiceUnavailable, message)
}
