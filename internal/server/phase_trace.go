package server

import (
	"encoding/json"
	"net/http"

	"github.com/cwj2001/cellglen/internal/phasetrace"
)

const phaseTraceHeader = "X-CellGlen-Phase-Trace"

func (s *sandboxGateway) traceRequest(w http.ResponseWriter, r *http.Request, name string) (http.ResponseWriter, *http.Request, *phasetrace.Recorder) {
	breakdown := s.cfg.PhaseTrace && r.Header.Get(phaseTraceHeader) == "1"
	limit := 16
	if s.otlp != nil {
		limit = 256
	}
	rec := s.otlp.PhaseRecorder(r.Context(), name, limit, breakdown)
	if rec == nil {
		return w, r, nil
	}
	if breakdown {
		w = &phaseTraceWriter{w, rec}
	}
	return w, r.WithContext(phasetrace.WithRecorder(r.Context(), rec)), rec
}

// Management responses commit an explicit status. Publish completed timings
// once, before that commit, including when an operation returns an error.
type phaseTraceWriter struct {
	http.ResponseWriter
	recorder *phasetrace.Recorder
}

func (w *phaseTraceWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *phaseTraceWriter) WriteHeader(status int) {
	data, _ := json.Marshal(w.recorder.Breakdown())
	w.Header().Set(phaseTraceHeader, string(data))
	w.ResponseWriter.WriteHeader(status)
}
