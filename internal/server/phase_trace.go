package server

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/cwj2001/cellglen/internal/phasetrace"
)

const phaseTraceHeader = "X-CellGlen-Phase-Trace"

type traceEntryKey struct{}
type traceEntry struct{ start, authenticated time.Time }

func withTraceEntry(r *http.Request, start time.Time) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), traceEntryKey{}, traceEntry{start, time.Now()}))
}

func (s *sandboxGateway) traceRequest(w http.ResponseWriter, r *http.Request, name string) (http.ResponseWriter, *http.Request, *phasetrace.Recorder) {
	breakdown := s.liveConfig().PhaseTrace && r.Header.Get(phaseTraceHeader) == "1"
	limit := 16
	otlp := s.currentOTLP()
	if otlp != nil {
		limit = 256
	}
	rec := otlp.PhaseRecorder(r.Context(), name, limit, breakdown)
	if rec == nil {
		return w, r, nil
	}
	if entry, ok := r.Context().Value(traceEntryKey{}).(traceEntry); ok {
		rec.Record(name, "auth", entry.start, entry.authenticated.Sub(entry.start))
		// Includes write admission, keyed body ingestion and queueing.
		rec.Record(name, "entry", entry.authenticated, time.Since(entry.authenticated))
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
