package nodeagent

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// WriteProbe writes a health response from trusted, public check names. A check
// failure makes the probe unavailable; dependency errors are never included.
func WriteProbe(w http.ResponseWriter, r *http.Request, checks map[string]bool) {
	status, body := http.StatusOK, "ok\n"
	for _, ok := range checks {
		if !ok {
			status, body = http.StatusServiceUnavailable, "not ready\n"
			break
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Query().Has("verbose") {
		if checks == nil {
			checks = map[string]bool{}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(struct {
			Ready  bool            `json:"ready"`
			Checks map[string]bool `json:"checks"`
		}{status == http.StatusOK, checks})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// WithProbes serves node-local probes on the existing mTLS listener. Guest and
// command traffic still goes through the original handler and its fencing.
func (a *Agent) WithProbes(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			path := r.URL.EscapedPath()
			if (path == "/livez" || path == "/readyz") && !guestproxy.HasSelection(r) &&
				r.Header.Values(HeaderPublicApp) == nil && !guestproxy.IsTCPTunnelUpgrade(r) {
				if path == "/livez" {
					WriteProbe(w, r, map[string]bool{"process": true})
				} else {
					a.serveReadinessProbe(w, r)
				}
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (a *Agent) serveReadinessProbe(w http.ResponseWriter, r *http.Request) {
	// Placement publishes the current close and fence state without requiring
	// the probe to queue behind admission or journal work.
	snapshot := a.infoEnvelope.current.Load()
	open := snapshot != nil && !snapshot.closed
	admissionReason := ""
	if snapshot != nil {
		admissionReason = snapshot.admissionReason
	}
	capacity := a.resources.ObserveCapacity(r.Context())
	kvm, helper := true, true
	for _, condition := range a.observeNodeConditions(r.Context(), capacity, admissionReason) {
		switch condition.Type {
		case NodeConditionKVMUnavailable:
			kvm = false
		case NodeConditionHelperDegraded:
			helper = false
		}
	}
	WriteProbe(w, r, map[string]bool{
		"worker":     open && capacity.Availability == "available",
		"admission":  open && admissionReason == "",
		"kvm":        kvm,
		"vmm_helper": helper && firecracker.ProbeHelperDaemon(a.cfg.Worker.HelperContext(r.Context()), a.cfg.Worker.Helper) == nil,
	})
}
