package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/store"
)

const diagnosticTimeout = 5 * time.Second
const diagnosticConcurrency = 16

// REDMetrics emits a complete scrape in one write. Keep operation and
// rejection series from the controller, resource and unexpected-exit series
// from the node only.
type redWriter struct {
	io.Writer
	node bool
}

func (w redWriter) Write(p []byte) (int, error) {
	for rest := p; len(rest) > 0; {
		end := bytes.Index(rest, []byte("\n# HELP "))
		if end < 0 {
			end = len(rest) - 1
		}
		family := rest[:end+1]
		rest = rest[end+1:]
		nodeOwned := bytes.HasPrefix(family, []byte("# HELP sandbox_shared_chunk_")) ||
			bytes.HasPrefix(family, []byte("# HELP sandbox_balloon_")) ||
			bytes.HasPrefix(family, []byte("# HELP sandbox_psi_")) ||
			bytes.HasPrefix(family, []byte("# HELP sandbox_tiered_")) ||
			bytes.HasPrefix(family, []byte("# HELP cellglen_sandbox_unexpected_exits_total "))
		if nodeOwned != w.node {
			continue
		}
		if _, err := w.Writer.Write(family); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// prometheusAPI adds the ServiceMonitor bearer form only at the scrape routes.
func (s *Server) prometheusAPI(next http.HandlerFunc) http.HandlerFunc {
	next = s.managementInput(next)
	metrics := &s.metricsAuth
	if s.cfg.hot != nil {
		metrics = &s.cfg.hot.metrics
	}
	return func(w http.ResponseWriter, r *http.Request) {
		keys := observability.PrometheusAPIKey(r)
		if !s.validAPIKey(keys) && !metrics.Authorize(keys) {
			reject(w, http.StatusUnauthorized, "invalid API key")
			return
		}
		observability.MarkTraceAuthorized(r.Context())
		next(w, r)
	}
}

func (s *Server) registerDiagnosticRoutes(mux *http.ServeMux) {
	s.diagnosticSlots = make(chan struct{}, diagnosticConcurrency)
	metrics := func(pattern string, noQuery bool, render func(context.Context, io.Writer) error) {
		mux.HandleFunc(pattern, s.prometheusAPI(func(w http.ResponseWriter, r *http.Request) {
			if rejectDiagnosticMetricsBody(w, r, true) {
				return
			}
			if noQuery && r.URL.RawQuery != "" {
				reject(w, http.StatusBadRequest, "invalid diagnostic query")
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), diagnosticTimeout)
			defer cancel()
			select {
			case s.diagnosticSlots <- struct{}{}:
			default:
				reject(w, 503, "diagnostics busy")
				return
			}
			var body bytes.Buffer
			err := func() error {
				defer func() { <-s.diagnosticSlots }()
				if err := ctx.Err(); err != nil {
					return err
				}
				return render(ctx, &body)
			}()
			if err != nil {
				reject(w, 503, "diagnostics response unavailable")
				return
			}
			// A slow reader must not hold admission for collector work.
			writeDiagnosticMetrics(w, r, ctx, &body, body.Len(), true)
		}))
	}
	// Remote Info does not carry node RED samples. Never synthesize a
	// fleet-wide gauge from the controller's uninitialized counters.
	var local *nodeagent.Agent
	if s.router != nil && len(s.cfg.Nodes) == 0 && !s.cfg.NodeRegistry.enabled() {
		for _, n := range s.router.nodes() {
			local, _ = n.service.(*nodeagent.Agent)
		}
	}
	metrics("GET /v1/diagnostics/red/metrics", false, func(ctx context.Context, w io.Writer) error {
		if h := s.cfg.hot; h != nil && h.Cert != nil {
			s.red.SetCertNotAfter(h.Cert.LeafNotAfter())
		}
		if err := s.red.WritePrometheus(redWriter{Writer: w}); err != nil {
			return err
		}
		if s.policy != nil {
			if err := store.WritePostgresPoolMetrics(w, s.policy.db.PostgresDB()); err != nil {
				return err
			}
		}
		if otlp := s.currentOTLP(); otlp != nil {
			if err := otlp.WritePrometheus(w); err != nil {
				return err
			}
		}
		if local == nil {
			return nil
		}
		if m := local.REDMetrics(); m != nil {
			if err := m.WritePrometheus(redWriter{Writer: w, node: true}); err != nil {
				return err
			}
		}
		return local.WriteRuntimeMetrics(ctx, w)
	})
	if s.failover != nil {
		metrics("GET /v1/diagnostics/failover/metrics", false, func(_ context.Context, w io.Writer) error {
			return s.failover.Metrics().WritePrometheus(w)
		})
	}
	metrics("GET /v1/diagnostics/nodes/metrics", true, s.writeFleetDiagnosticMetrics)
	mux.HandleFunc("GET /v1/diagnostics/nodes/{nodeID}", s.api(s.diagnosticHandler("summary")))
	mux.HandleFunc("GET /v1/diagnostics/nodes/{nodeID}/metrics", s.prometheusAPI(s.diagnosticHandler("metrics")))
	mux.HandleFunc("GET /v1/diagnostics/nodes/{nodeID}/operations", s.api(s.diagnosticHandler("operations")))
	mux.HandleFunc("GET /v1/diagnostics/nodes/{nodeID}/backlog", s.api(s.diagnosticHandler("backlog")))
	mux.HandleFunc("GET /v1/diagnostics/nodes/{nodeID}/operation", s.api(s.diagnosticHandler("operation")))
	mux.HandleFunc("GET /v1/diagnostics/sandboxes/{sandboxID}", s.api(s.diagnosticHandler("sandbox")))
	mux.HandleFunc("GET /sandboxes/{sandboxID}/logs", s.api(s.diagnosticHandler("logs")))
	mux.HandleFunc("GET /v2/sandboxes/{sandboxID}/logs", s.api(s.diagnosticHandler("logs")))
	mux.HandleFunc("GET /v1/diagnostics/sandboxes/{sandboxID}/egress", s.api(s.egressAuditHandler))
	mux.HandleFunc("GET /v1/diagnostics/sandboxes/{sandboxID}/egress/metrics", s.api(s.egressAuditHandler))
}

func (s *Server) writeFleetDiagnosticMetrics(ctx context.Context, w io.Writer) error {
	// Leave time to encode and deliver the scrape even when some nodes time out.
	const workers = 8
	collect, cancel := context.WithTimeout(ctx, diagnosticTimeout-500*time.Millisecond)
	defer cancel()
	router := s.router
	nodes := router.nodes()
	observations := make([]diagnostics.FleetObservation, len(nodes))
	var next atomic.Int64
	var group sync.WaitGroup
	for range min(workers, len(nodes)) {
		group.Go(func() {
			for collect.Err() == nil {
				i := int(next.Add(1) - 1)
				if i >= len(nodes) {
					return
				}
				observations[i].Summary = s.scrapeDiagnosticNode(collect, nodes[i])
			}
		})
	}
	group.Wait()

	// Do not publish samples from an owner removed/fenced during collection.
	router.mu.RLock()
	kept := observations[:0]
	for i, n := range nodes {
		if router.byID[n.config.ID] != n || s.isNodeFencedLocked(n) {
			continue
		}
		obs := observations[i]
		obs.NodeID = n.config.ID
		if obs.Summary != nil && obs.Summary.Owner != n.info.Owner {
			obs.Summary = nil
		}
		kept = append(kept, obs)
	}
	router.mu.RUnlock()
	return diagnostics.WriteFleetMetrics(w, kept)
}

func (s *Server) scrapeDiagnosticNode(ctx context.Context, n *executionNode) *diagnostics.Node {
	d := s.router
	d.mu.RLock()
	reader, ok := n.service.(nodeagent.DiagnosticService)
	owner := n.info.Owner
	eligible := d.byID[n.config.ID] == n && !s.isNodeFencedLocked(n) && n.capabilityObserved && n.info.Diagnostics
	d.mu.RUnlock()
	if !ok || !eligible {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	stop := context.AfterFunc(n.routeCtx, cancel)
	defer stop()
	query := diagnostics.Query{Kind: "summary"}
	result, err := reader.Diagnostics(ctx, query)
	if err != nil || ctx.Err() != nil || result.Owner != owner || !nodeagent.ValidateDiagnosticResult(query, result) {
		return nil
	}
	return &result
}

func diagnosticQuery(r *http.Request, kind string) (diagnostics.Query, error) {
	invalid := errors.New("invalid diagnostic query")
	// Metrics is a private presentation choice, never a new node wire query.
	if kind == "metrics" {
		kind = "summary"
	}
	// Bound encoded input before parsing; escaped values may occupy three bytes
	// per decoded byte. This is not an offset or an unbounded filter language.
	if len(r.URL.RawQuery) > 3*(diagnostics.MaxCursorBytes+diagnostics.MaxKeyBytes)+64 {
		return diagnostics.Query{}, invalid
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return diagnostics.Query{}, invalid
	}
	query := diagnostics.Query{Kind: kind}
	for key, entries := range values {
		if len(entries) != 1 || !utf8.ValidString(entries[0]) {
			return diagnostics.Query{}, invalid
		}
		switch key {
		case "key":
			if kind != "operation" || len(entries[0]) > diagnostics.MaxKeyBytes || strings.ContainsAny(entries[0], "\r\n\x00") {
				return diagnostics.Query{}, invalid
			}
			query.Key = entries[0]
		case "cursor":
			if (kind != "operations" && kind != "sandbox" && kind != "backlog") || len(entries[0]) > diagnostics.MaxCursorBytes {
				return diagnostics.Query{}, invalid
			}
			query.Cursor = entries[0]
		case "since":
			if kind != "logs" {
				return diagnostics.Query{}, invalid
			}
			var ok bool
			query.Since, ok = diagnostics.ParseLogSince(entries[0])
			if !ok {
				return diagnostics.Query{}, invalid
			}
		case "limit":
			if kind != "operations" && kind != "sandbox" && kind != "backlog" && kind != "logs" {
				return diagnostics.Query{}, invalid
			}
			for _, c := range entries[0] {
				if c < '0' || c > '9' {
					return diagnostics.Query{}, invalid
				}
			}
			query.Limit, err = strconv.Atoi(entries[0])
			if err != nil || query.Limit < 1 || query.Limit > diagnostics.MaxLimit {
				return diagnostics.Query{}, invalid
			}
		default:
			return diagnostics.Query{}, invalid
		}
	}
	if kind == "operation" && query.Key == "" {
		return diagnostics.Query{}, invalid
	}
	if kind == "operations" || kind == "sandbox" || kind == "backlog" {
		if query.Limit == 0 {
			query.Limit = diagnostics.DefaultLimit
		}
	}
	return query, nil
}

// In-process callers can use a recorder with no underlying net/http transport.
func inProcessDiagnosticWriter(r *http.Request, err error) bool {
	return errors.Is(err, http.ErrNotSupported) && r.Context().Value(http.ServerContextKey) == nil
}

func rejectDiagnosticMetricsBody(w http.ResponseWriter, r *http.Request, allowInProcess bool) bool {
	if r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
		return false
	}
	if r.ProtoMajor == 1 {
		// net/http may drain the original body while responding or finalizing
		// the request. Close it under an immediate deadline before any work.
		r.Close = true
		w.Header().Set("Connection", "close")
		controller := http.NewResponseController(w)
		if err := controller.SetReadDeadline(time.Now()); err == nil {
			if r.Body != nil {
				_ = r.Body.Close()
			}
			if controller.SetReadDeadline(time.Time{}) != nil {
				panic(http.ErrAbortHandler)
			}
		} else if !allowInProcess || !inProcessDiagnosticWriter(r, err) {
			// An opaque real server owns the original-body cleanup.
			panic(http.ErrAbortHandler)
		}
	} else if r.Body != nil {
		// HTTP/2 closes the request stream body without HTTP/1's unread-body drain.
		_ = r.Body.Close()
	}
	reject(w, 400, "invalid diagnostic query")
	return true
}

func writeDiagnosticMetrics(w http.ResponseWriter, r *http.Request, ctx context.Context, body io.WriterTo, size int, allowInProcess bool) {
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil {
		reject(w, 503, "diagnostics response unavailable")
		return
	}
	controller := http.NewResponseController(w)
	if err := controller.SetWriteDeadline(deadline); err == nil {
		if r.ProtoMajor == 1 {
			defer controller.SetWriteDeadline(time.Time{})
		}
		// Leave HTTP/2's stream deadline active through END_STREAM.
	} else if !allowInProcess || !inProcessDiagnosticWriter(r, err) {
		reject(w, 503, "diagnostics response unavailable")
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// A fixed length avoids an unbounded chunked trailer after deadline reset.
	w.Header().Set("Content-Length", strconv.Itoa(size))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		if _, err := body.WriteTo(w); err != nil {
			panic(http.ErrAbortHandler)
		}
	}
	// Flush buffered data before clearing the HTTP/1 deadline. Abort on failure
	// rather than letting net/http finalize the write after the deadline reset.
	if controller.Flush() != nil {
		panic(http.ErrAbortHandler)
	}
}

func (s *Server) diagnosticHandler(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if (kind == "metrics" || kind == "logs") && rejectDiagnosticMetricsBody(w, r, kind == "logs") {
			return
		}
		query, err := diagnosticQuery(r, kind)
		id := r.PathValue("nodeID")
		if kind == "sandbox" || kind == "logs" {
			id = r.PathValue("sandboxID")
			query.SandboxID = id
		}
		if err != nil || !identifier.MatchString(id) {
			reject(w, 400, "invalid diagnostic query")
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
		if ctx.Err() != nil {
			reject(w, 503, "diagnostics unavailable")
			return
		}
		var node *executionNode
		if kind == "sandbox" || kind == "logs" {
			node, err = s.router.resolve(id)
		} else {
			s.router.mu.RLock()
			node = s.router.byID[id]
			s.router.mu.RUnlock()
		}
		if err != nil || node == nil {
			reject(w, 404, "diagnostic identity not found")
			return
		}
		// Copy only capability and pinned authority under the directory lock.
		// Lease/admission freshness never selects another execution owner.
		s.router.mu.RLock()
		observed, supported, owner, service := node.capabilityObserved, node.info.Diagnostics, node.info.Owner, node.service
		active := s.router.byID[node.config.ID] == node && !s.isNodeFencedLocked(node)
		s.router.mu.RUnlock()
		if !observed || !active {
			reject(w, 503, "diagnostics unavailable")
			return
		}
		if !supported {
			reject(w, 501, "node diagnostics unsupported")
			return
		}
		diagnostic, ok := service.(nodeagent.DiagnosticService)
		if !ok {
			reject(w, 501, "node diagnostics unsupported")
			return
		}
		result, err := diagnostic.Diagnostics(ctx, query)
		if err != nil {
			diagnosticError(w, err)
			return
		}
		s.router.mu.RLock()
		active = s.router.byID[node.config.ID] == node && !s.isNodeFencedLocked(node)
		s.router.mu.RUnlock()
		if !active || ctx.Err() != nil || result.Owner != owner || !nodeagent.ValidateDiagnosticResult(query, result) {
			reject(w, 503, "diagnostics unavailable")
			return
		}
		if kind == "logs" {
			writeDiagnosticJSON(w, result.Logs)
			return
		}
		if kind == "metrics" {
			text, err := diagnostics.RenderMetrics(result)
			if err != nil {
				reject(w, 503, "diagnostics response unavailable")
				return
			}
			writeDiagnosticMetrics(w, r, ctx, strings.NewReader(text), len(text), false)
			return
		}
		writeDiagnosticJSON(w, result)
	}
}

func diagnosticError(w http.ResponseWriter, err error) {
	var execution *nodeagent.Error
	switch {
	case errors.Is(err, nodeagent.ErrNotFound):
		reject(w, 404, "diagnostic identity not found")
	case errors.Is(err, nodeagent.ErrDenied):
		reject(w, 401, "diagnostics denied")
	case errors.As(err, &execution) && execution.Code == "invalid_request":
		reject(w, 400, "invalid diagnostic query")
	default:
		reject(w, 503, "diagnostics unavailable")
	}
}

func writeDiagnosticJSON(w http.ResponseWriter, value any) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw)+1 > diagnostics.MaxResponseBytes {
		reject(w, 503, "diagnostics response unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
	_, _ = io.WriteString(w, "\n")
}
