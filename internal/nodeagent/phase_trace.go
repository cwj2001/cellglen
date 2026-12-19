package nodeagent

import (
	"encoding/json"
	"net/http"

	"github.com/cwj2001/cellglen/internal/phasetrace"
)

const (
	phaseTraceHeader     = "X-CellGlen-Phase-Trace"
	phaseBreakdownHeader = "X-CellGlen-Phase-Trace-Breakdown"
)

// Only authenticated management requests opt in. Unwrap preserves the
// response controller's read-deadline support during bounded JSON ingestion.
func traceManagement(w http.ResponseWriter, r *http.Request, op string) (http.ResponseWriter, *http.Request) {
	if one(r, phaseTraceHeader) != "1" {
		return w, r
	}
	rec := phasetrace.NewRecorder(op, 256)
	return &traceResponse{w, rec, rec.Start("nodeagent", op)}, r.WithContext(phasetrace.WithRecorder(r.Context(), rec))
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
