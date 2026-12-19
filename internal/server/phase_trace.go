package server

import (
	"encoding/json"
	"net/http"

	"github.com/cwj2001/cellglen/internal/phasetrace"
)

const phaseTraceHeader = "X-CellGlen-Phase-Trace"

func (s *sandboxGateway) traceRequest(w http.ResponseWriter, r *http.Request, name string) (http.ResponseWriter, *http.Request, *phasetrace.Recorder) {
	if !s.cfg.PhaseTrace || r.Header.Get(phaseTraceHeader) != "1" {
		return w, r, nil
	}
	rec := phasetrace.NewRecorder(name, 16)
	return &phaseTraceWriter{w, rec}, r.WithContext(phasetrace.WithRecorder(r.Context(), rec)), rec
}

// Management responses commit an explicit status. Publish completed timings
// once, before that commit, including when an operation returns an error.
type phaseTraceWriter struct {
	http.ResponseWriter
	recorder *phasetrace.Recorder
}

func (w *phaseTraceWriter) WriteHeader(status int) {
	data, _ := json.Marshal(w.recorder.Breakdown())
	w.Header().Set(phaseTraceHeader, string(data))
	w.ResponseWriter.WriteHeader(status)
}
