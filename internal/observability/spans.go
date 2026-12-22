package observability

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/phasetrace"
)

type httpTraceKey struct{}

// MarkTraceAuthorized admits telemetry only; it never grants access. The
// request and its child spans share the decision, including parallel batch
// handlers and data-plane authorization that completes during forwarding.
func MarkTraceAuthorized(ctx context.Context) {
	if admitted, ok := ctx.Value(httpTraceKey{}).(*atomic.Bool); ok {
		admitted.Store(true)
	}
}

func traceAdmitted(ctx context.Context) bool {
	admitted, ok := ctx.Value(httpTraceKey{}).(*atomic.Bool)
	return !ok || admitted.Load() // non-HTTP operations have no request gate
}

// Span is an in-process operation. Its zero value is disabled. The child
// context is also the one to propagate to the next service.
type Span struct {
	exporter *OTLPExporter
	ctx      context.Context
	name     string
	start    time.Time
}

func (e *OTLPExporter) Start(ctx context.Context, name string) (context.Context, Span) {
	if e == nil {
		return ctx, Span{}
	}
	if parent, ok := TraceContextFromContext(ctx); ok && !parent.IsSampled() {
		return ctx, Span{}
	}
	child, _, err := StartChildSpan(ctx, true)
	if err != nil {
		return ctx, Span{}
	}
	return child, Span{e, child, name, time.Now()}
}

func (s Span) End(ok bool) {
	if s.exporter != nil && traceAdmitted(s.ctx) {
		s.exporter.RecordSpan(s.ctx, s.name, SpanKindInternal, s.start, time.Now(), spanStatus(ok), nil)
	}
}

func spanStatus(ok bool) int {
	if ok {
		return StatusOK
	}
	return StatusError
}

// PhaseRecorder does not capture the HTTP request: the worker can complete
// phases after an asynchronous admission response has already been sent.
func (e *OTLPExporter) PhaseRecorder(ctx context.Context, name string, limit int, breakdown bool) *phasetrace.Recorder {
	if e != nil {
		if parent, ok := TraceContextFromContext(ctx); ok && parent.IsSampled() && traceAdmitted(ctx) {
			return phasetrace.NewObservedRecorder(name, limit, breakdown, func(category, phase string, start, end time.Time) {
				child, err := ChildSpan(parent)
				if err == nil {
					e.RecordSpan(WithTraceContext(context.Background(), child), category+"/"+phase, SpanKindInternal, start, end, 0, nil)
				}
			})
		}
	}
	if breakdown {
		return phasetrace.NewRecorder(name, limit)
	}
	return nil
}

// The response controller unwraps this writer for full-duplex transfers,
// deadlines and flushing. Upgrades commit 101 directly on the hijacked socket.
type spanWriter struct {
	http.ResponseWriter
	status int
}

func (w *spanWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *spanWriter) WriteHeader(status int) {
	if w.status == 0 && (status >= 200 || status == http.StatusSwitchingProtocols) {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *spanWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *spanWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil && w.status == 0 {
		w.status = http.StatusSwitchingProtocols
	}
	return conn, rw, err
}

// HTTPHandler propagates the W3C span independently of export admission.
// Routes must call MarkTraceAuthorized after their own authentication checks.
// A private relay must not append a second traceparent to a guest response.
func (e *OTLPExporter) HTTPHandler(next http.Handler, respond bool) http.Handler {
	if e == nil {
		if respond {
			return TraceparentMiddleware(next, false)
		}
		return next
	}
	return traceparentMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tc, _ := TraceContextFromContext(r.Context()); !tc.IsSampled() {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		var admitted atomic.Bool
		r = r.WithContext(context.WithValue(r.Context(), httpTraceKey{}, &admitted))
		out := &spanWriter{ResponseWriter: w}
		completed := false
		defer func() {
			if !admitted.Load() {
				return
			}
			status := out.status
			if status == 0 {
				status = http.StatusOK
				if !completed {
					status = http.StatusInternalServerError
				}
			}
			// Never export raw paths, query strings, headers, or arbitrary
			// method tokens. ServeMux patterns contain only static templates.
			method := r.Method
			switch method {
			case "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "CONNECT":
			default:
				method = "_OTHER"
			}
			name := r.Pattern
			if name == "" || name == "/" {
				name = "HTTP " + method
			}
			e.RecordSpan(r.Context(), name, SpanKindServer, start, time.Now(), spanStatus(completed && status < 500), map[string]string{
				"http.request.method": method, "http.response.status_code": strconv.Itoa(status),
			})
		}()
		next.ServeHTTP(out, r)
		completed = true
	}), true, respond)
}

// TraceHandler is for management operations, whose HTTP status represents
// the outcome. A command RPC instead reports the result in its envelope.
func (e *OTLPExporter) TraceHandler(name string, next http.HandlerFunc) http.HandlerFunc {
	if e == nil {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, span := e.Start(r.Context(), name)
		if span.exporter == nil {
			next(w, r)
			return
		}
		out := &spanWriter{ResponseWriter: w}
		completed := false
		defer func() { span.End(completed && out.status < 400) }()
		next(out, r.WithContext(ctx))
		completed = true
	}
}
