package nodeagent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/cwj2001/cellglen/internal/egressaudit"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/observability"
)

func (a *Agent) closeTelemetry() error {
	if a.otlp == nil && a.sandboxMetrics == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var err error
	if a.sandboxMetrics != nil {
		err = a.sandboxMetrics.Close(ctx)
	}
	if a.otlp != nil {
		err = errors.Join(err, a.otlp.Close(ctx))
	}
	return err
}

// A scraper can use a distinct, metrics-only client certificate. Otherwise
// require exactly the same mTLS identity and owner pins as a control RPC.
// A data-gateway certificate never grants access to host observations.
func (a *Agent) canScrape(r *http.Request) bool {
	if guestproxy.HasSelection(r) || guestproxy.HasUpgradeIntent(r) || r.Header.Values(HeaderPublicApp) != nil || r.URL.RawQuery != "" {
		return false
	}
	if role := a.cfg.MetricsIdentity; role != "" && r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 && r.TLS.PeerCertificates[0].Subject.CommonName == role {
		return true
	}
	_, ok := a.authorized(r, false)
	return ok
}

func (a *Agent) serveMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.canScrape(r) {
		http.Error(w, "execution authorization denied", http.StatusForbidden)
		return
	}
	observability.MarkTraceAuthorized(r.Context())
	select {
	case a.diagnosticSlots <- struct{}{}:
		defer func() { <-a.diagnosticSlots }()
	default:
		http.Error(w, "diagnostics busy", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if m := a.REDMetrics(); m != nil && m.WritePrometheus(w) != nil {
		panic(http.ErrAbortHandler)
	}
	if a.otlp != nil && a.otlp.WritePrometheus(w) != nil {
		panic(http.ErrAbortHandler)
	}
	if a.WriteRuntimeMetrics(r.Context(), w) != nil {
		panic(http.ErrAbortHandler)
	}
}

// WriteRuntimeMetrics supplies host-only families to both the standalone
// node endpoint and the local controller. No per-sandbox lookup is needed.
func (a *Agent) WriteRuntimeMetrics(ctx context.Context, w io.Writer) error {
	if a.sandboxMetrics != nil {
		if err := a.sandboxMetrics.WritePrometheus(w); err != nil {
			return err
		}
	}
	if audit := a.egressAudit; audit != nil && audit.store != nil {
		if _, err := io.WriteString(w, egressaudit.RenderMetrics(audit.store.Snapshot())); err != nil {
			return err
		}
	}
	return a.writeHelperMetrics(ctx, w)
}
