package nodeagent

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/phasetrace"
)

const (
	phaseTraceHeader     = "X-CellGlen-Phase-Trace"
	phaseBreakdownHeader = "X-CellGlen-Phase-Trace-Breakdown"
)

// Only authenticated management requests opt in. Unwrap preserves the
// response controller's read-deadline support during bounded JSON ingestion.
func (a *Agent) traceManagement(w http.ResponseWriter, r *http.Request, op string) (http.ResponseWriter, *http.Request) {
	observability.MarkTraceAuthorized(r.Context())
	if one(r, phaseTraceHeader) != "1" {
		return w, r
	}
	rec := a.otlp.PhaseRecorder(r.Context(), op, 256, true)
	return &traceResponse{w, rec, rec.Start("nodeagent", op)}, r.WithContext(phasetrace.WithRecorder(r.Context(), rec))
}

// Only allowlisted operations become span names; never copy command bodies,
// keys, sandbox secrets, or error strings into telemetry.
func (a *Agent) traceCommand(ctx context.Context, op string) (context.Context, observability.Span) {
	var name string
	switch op {
	case "create":
		name = "create"
	case "pause", "hibernate", "remoteHibernate":
		name = "pause"
	case "resume", "restore", "checkpointRestore":
		name = "resume"
	case "remove", "cancelStartup":
		name = "delete"
	default:
		return ctx, observability.Span{}
	}
	ctx, span := a.otlp.Start(ctx, name)
	if phasetrace.FromContext(ctx) == nil && (name == "create" || name == "resume" || name == "pause") {
		ctx = phasetrace.WithRecorder(ctx, a.otlp.PhaseRecorder(ctx, name, 256, false))
	}
	return ctx, span
}

type traceResponse struct {
	http.ResponseWriter
	rec  *phasetrace.Recorder
	span phasetrace.Span
}

func (w *traceResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *traceResponse) finish() {
	if w.rec != nil {
		w.span.End()
		data, _ := json.Marshal(w.rec.Breakdown())
		w.Header().Set(phaseBreakdownHeader, string(data))
		w.rec = nil
	}
}

func (w *traceResponse) WriteHeader(status int) {
	w.finish()
	w.ResponseWriter.WriteHeader(status)
}

func (w *traceResponse) Write(p []byte) (int, error) {
	w.finish()
	return w.ResponseWriter.Write(p)
}
