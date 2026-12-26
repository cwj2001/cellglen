package nodeagent

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/phasetrace"
)

const (
	phaseTraceHeader     = "X-CellGlen-Phase-Trace"
	phaseBreakdownHeader = "X-CellGlen-Phase-Trace-Breakdown"
)

// Import diagnostics only after checking the response's execution owner.
// A broken or old peer cannot change command disposition, overwrite a
// controller timing or supply unbounded response labels.
func mergeNodeTrace(rec *phasetrace.Recorder, headers []string) {
	if len(headers) != 1 || len(headers[0]) > 8192 {
		return
	}
	var values map[string]int64
	if json.Unmarshal([]byte(headers[0]), &values) != nil || len(values) > 80 {
		return
	}
	for key, value := range values {
		label, count := strings.CutPrefix(key, "count/")
		category, name, ok := strings.Cut(label, "/")
		if !ok || len(name) == 0 || len(name) > 48 || strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" {
			continue
		}
		switch category {
		case "uffd", "sqlite", "cgroup", "create", "restore", "hibernate", "nodeagent":
			if count {
				rec.AddCounter(category, name, value)
			} else {
				rec.AddTiming("node/"+category, name, value)
			}
		}
	}
}

func (a *Agent) serveTracedHTTP(w http.ResponseWriter, r *http.Request) {
	if exporter := a.runtimePolicy.otlp.Load(); exporter != nil {
		exporter.HTTPHandler(http.HandlerFunc(a.serveHTTP), false).ServeHTTP(w, r)
		return
	}
	a.serveHTTP(w, r)
}

func (a *Agent) phaseTraceEnabled() bool {
	configured := a.cfg.PhaseTrace
	if p := a.runtimePolicy.current.Load(); p != nil {
		configured = p.limits.PhaseTrace
	}
	return configured == nil || *configured
}

// Only authenticated management requests opt in. Unwrap preserves the
// response controller's read-deadline support during bounded JSON ingestion.
func (a *Agent) traceManagement(w http.ResponseWriter, r *http.Request, op string) (http.ResponseWriter, *http.Request) {
	observability.MarkTraceAuthorized(r.Context())
	if !a.phaseTraceEnabled() || one(r, phaseTraceHeader) != "1" {
		return w, r
	}
	rec := a.runtimePolicy.otlp.Load().PhaseRecorder(r.Context(), op, 256, true)
	return &traceResponse{w, rec, rec.Start("nodeagent", op)}, r.WithContext(phasetrace.WithRecorder(r.Context(), rec))
}

// Only allowlisted operations become span names; never copy command bodies,
// keys, sandbox secrets, or error strings into telemetry.
func traceCommand(exporter *observability.OTLPExporter, ctx context.Context, op string) (context.Context, observability.Span) {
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
	ctx, span := exporter.Start(ctx, name)
	if phasetrace.FromContext(ctx) == nil && (name == "create" || name == "resume" || name == "pause") {
		ctx = phasetrace.WithRecorder(ctx, exporter.PhaseRecorder(ctx, name, 256, false))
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
