package server

import (
	"context"
	"net/http"
	"slices"

	"github.com/cwj2001/cellglen/internal/nodeagent"
)

// WithHealthProbes preserves the data-plane dispatch priority even for guests
// that expose health endpoints with the same names as the controller.
func (s *Server) WithHealthProbes(next http.Handler) http.Handler {
	probes := healthProbes{nodes: s.readiness}
	if s.cfg.PostgresDSNFile != "" {
		probes.pg = s.policy.db.PostgresDB().PingContext
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if r.Method != http.MethodGet || path != "/livez" && path != "/readyz" || r.URL.EscapedPath() != path || s.isDataRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		if path == "/livez" {
			nodeagent.WriteProbe(w, r, map[string]bool{"process": true})
			return
		}
		probes.ready(w, r)
	})
}

type healthProbes struct {
	nodes func() readinessStatus
	pg    func(context.Context) error
}

func (p healthProbes) ready(w http.ResponseWriter, r *http.Request) {
	// Preserve the existing readiness/admission distinction: a drained node
	// can still serve existing sandboxes. Only the database is excludable.
	status := p.nodes()
	if status.Reason == "shutting_down" {
		writeJSON(w, http.StatusServiceUnavailable, status)
		return
	}
	q := r.URL.Query()
	var checks map[string]bool
	if q.Has("verbose") {
		checks = map[string]bool{"nodes": status.Ready}
	}
	if p.pg != nil && !slices.Contains(q["exclude"], "pg") {
		ctx, cancel := context.WithTimeout(r.Context(), observationTimeout)
		err := p.pg(ctx)
		cancel()
		if checks != nil {
			checks["pg"] = err == nil
		}
		if err != nil && status.Ready {
			status.Ready, status.Admitting, status.Reason = false, false, "pg_unavailable"
		}
	}
	code := http.StatusOK
	if !status.Ready {
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, struct {
		readinessStatus
		Checks map[string]bool `json:"checks,omitempty"`
	}{status, checks})
}
