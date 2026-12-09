package server

import (
	"context"
	"github.com/cwj2001/cellglen/internal/egressaudit"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func (s *Server) egressAuditHandler(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		if r.ProtoMajor == 1 {
			r.Close = true
			w.Header().Set("Connection", "close")
			controller := http.NewResponseController(w)
			if controller.SetReadDeadline(time.Now()) != nil {
				panic(http.ErrAbortHandler)
			}
			if r.Body != nil {
				_ = r.Body.Close()
			}
			if controller.SetReadDeadline(time.Time{}) != nil {
				panic(http.ErrAbortHandler)
			}
		} else if r.Body != nil {
			_ = r.Body.Close()
		}
		reject(w, 400, "invalid audit query")
		return
	}
	id := r.PathValue("sandboxID")
	if !identifier.MatchString(id) || len(r.URL.RawQuery) > 6400 {
		reject(w, 400, "invalid audit query")
		return
	}
	v, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		reject(w, 400, "invalid audit query")
		return
	}
	q := nodeagent.EgressAuditQuery{SandboxID: id}
	for k, vs := range v {
		if len(vs) != 1 {
			reject(w, 400, "invalid audit query")
			return
		}
		switch k {
		case "limit":
			q.Limit, err = strconv.Atoi(vs[0])
		case "cursor":
			q.Cursor = vs[0]
		default:
			err = strconv.ErrSyntax
		}
		if err != nil {
			reject(w, 400, "invalid audit query")
			return
		}
	}
	if q.Limit < 0 || q.Limit > 100 || len(q.Cursor) > 2048 {
		reject(w, 400, "invalid audit query")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), diagnosticTimeout)
	defer cancel()
	select {
	case s.diagnosticSlots <- struct{}{}:
		defer func() { <-s.diagnosticSlots }()
	default:
		reject(w, 503, "diagnostics busy")
		return
	}
	node, err := s.router.resolve(id)
	if err != nil || node == nil {
		reject(w, 404, "diagnostic identity not found")
		return
	}
	s.router.mu.RLock()
	observed, owner, service := node.capabilityObserved, node.info.Owner, node.service
	s.router.mu.RUnlock()
	if !observed {
		reject(w, 503, "diagnostics unavailable")
		return
	}
	audit, ok := service.(nodeagent.EgressAuditService)
	if !ok {
		reject(w, 501, "egress audit unsupported")
		return
	}
	result, err := audit.EgressAudit(ctx, q)
	if err != nil {
		diagnosticError(w, err)
		return
	}
	if ctx.Err() != nil || result.Owner != owner || !nodeagent.ValidateEgressAudit(q, result) {
		reject(w, 503, "diagnostics unavailable")
		return
	}
	if strings.HasSuffix(r.URL.Path, "/metrics") {
		controller := http.NewResponseController(w)
		deadline, _ := ctx.Deadline()
		if controller.SetWriteDeadline(deadline) != nil {
			reject(w, 503, "diagnostics unavailable")
			return
		}
		if r.ProtoMajor == 1 {
			defer controller.SetWriteDeadline(time.Time{})
		}
		body := egressaudit.RenderMetrics(result.Page.Counters)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if _, err = w.Write([]byte(body)); err != nil {
			panic(http.ErrAbortHandler)
		}
		if controller.Flush() != nil {
			panic(http.ErrAbortHandler)
		}
		return
	}
	writeDiagnosticJSON(w, result)
}
