package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

const otlpTestTimeout = 10 * time.Second

var otlpTestStart = time.Unix(1_700_000_000, 17)

type otlpTestSpan struct {
	TraceID    string  `json:"traceId"`
	SpanID     string  `json:"spanId"`
	ParentID   *string `json:"parentSpanId"`
	Name       string  `json:"name"`
	Kind       int     `json:"kind"`
	Start      string  `json:"startTimeUnixNano"`
	End        string  `json:"endTimeUnixNano"`
	Flags      int     `json:"flags"`
	Attributes []struct {
		Key   string            `json:"key"`
		Value map[string]string `json:"value"`
	} `json:"attributes"`
	DroppedAttributes int `json:"droppedAttributesCount"`
	Status            struct {
		Code int `json:"code"`
	} `json:"status"`
}

type otlpTestPayload struct {
	ResourceSpans []struct {
		Resource struct {
			Attributes []struct {
				Key   string            `json:"key"`
				Value map[string]string `json:"value"`
			} `json:"attributes"`
		} `json:"resource"`
		ScopeSpans []struct {
			Spans []otlpTestSpan `json:"spans"`
		} `json:"scopeSpans"`
	} `json:"resourceSpans"`
}

func otlpTestContext(t *testing.T) (context.Context, TraceContext) {
	t.Helper()
	tc, err := ParseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-03")
	if err != nil {
		t.Fatal(err)
	}
	return WithTraceContext(context.Background(), tc), tc
}

func otlpTestOpen(t *testing.T, c OTLPConfig, defaultService string) *OTLPExporter {
	t.Helper()
	c.Enabled = true
	e, err := c.Open(defaultService)
	if err != nil || e == nil {
		t.Fatalf("open exporter: %v", err)
	}
	t.Cleanup(func() { otlpTestClose(t, e) })
	return e
}

func otlpTestClose(t *testing.T, e *OTLPExporter) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), otlpTestTimeout)
	defer cancel()
	if err := e.Close(ctx); err != nil {
		t.Error("close exporter:", err)
	}
}

func otlpTestReceive[T any](t *testing.T, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(otlpTestTimeout):
		t.Fatal("timed out waiting for collector")
		var zero T
		return zero
	}
}

func otlpTestRecord(t *testing.T, e *OTLPExporter, ctx context.Context, name string) {
	t.Helper()
	if !e.RecordSpan(ctx, name, SpanKindInternal, otlpTestStart, otlpTestStart, StatusOK, nil) {
		t.Fatalf("span %q was not queued", name)
	}
}

func TestOTLPExporterProtocolContextAndDrain(t *testing.T) {
	requests := make(chan otlpTestPayload, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.RequestURI != "/collector/v1/traces" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" {
			t.Errorf("unexpected collector request: %s %s content-type=%q accept=%q", r.Method, r.RequestURI, r.Header.Get("Content-Type"), r.Header.Get("Accept"))
		}
		if r.Header.Get("Authorization") != "Bearer initial-test-token" || r.Header.Get("X-Tenant") != "tenant1" {
			t.Error("custom HTTP headers not snapshotted")
		}
		var p otlpTestPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Error("invalid OTLP JSON:", err)
		}
		select {
		case requests <- p:
		default:
			t.Error("unexpected extra collector request")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(server.Close)
	headers := OTLPHeaders{"Authorization": "Bearer initial-test-token", "x-tenant": "tenant1"}
	e := otlpTestOpen(t, OTLPConfig{Endpoint: server.URL + "/collector/", ServiceName: "controller", Headers: headers, FlushIntervalMs: 60000}, "unused-default")
	headers["Authorization"] = "Bearer updated-test-token"
	rootCtx, root := otlpTestContext(t)
	childCtx, child, err := StartChildSpan(rootCtx, false)
	if err != nil {
		t.Fatal(err)
	}
	unsampled := root
	unsampled.Flags = unsampled.Flags.WithSampled(false)
	for _, ctx := range []context.Context{nil, context.Background(), WithTraceContext(rootCtx, unsampled)} {
		if e.RecordSpan(ctx, "ignored", SpanKindServer, otlpTestStart, otlpTestStart, StatusOK, nil) {
			t.Fatal("missing or unsampled context queued a span")
		}
	}
	attrs := map[string]string{"http.route": "/sandboxes/{id}", "empty": ""}
	if !e.RecordSpan(rootCtx, "request", SpanKindServer, otlpTestStart, otlpTestStart.Add(49*time.Nanosecond), StatusOK, attrs) {
		t.Fatal("sampled root span was not queued")
	}
	attrs["http.route"] = "/changed"
	delete(attrs, "empty")
	attrs["injected"] = "late"
	canceledChild, cancel := context.WithCancel(childCtx)
	cancel()
	if !e.RecordSpan(canceledChild, "phase", SpanKindInternal, otlpTestStart, otlpTestStart.Add(time.Second), StatusError, nil) {
		t.Fatal("sampled child span was not queued")
	}
	otlpTestClose(t, e)
	if got := e.DroppedCount(); got != 0 {
		t.Errorf("DroppedCount = %d, want 0", got)
	}
	p := otlpTestReceive(t, requests)
	if len(p.ResourceSpans) != 1 || len(p.ResourceSpans[0].ScopeSpans) != 1 {
		t.Fatalf("invalid resource/scope envelope: %+v", p)
	}
	rs := p.ResourceSpans[0]
	if len(rs.Resource.Attributes) != 1 || rs.Resource.Attributes[0].Key != "service.name" || rs.Resource.Attributes[0].Value["stringValue"] != "controller" {
		t.Errorf("invalid service.name resource: %+v", rs.Resource)
	}
	spans := rs.ScopeSpans[0].Spans
	if len(spans) != 2 {
		t.Fatalf("batched %d spans, want 2", len(spans))
	}
	first, second := spans[0], spans[1]
	if first.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || first.SpanID != "00f067aa0ba902b7" || first.ParentID != nil || first.Flags != 3 || first.Name != "request" || first.Kind != 2 || first.Status.Code != 1 || first.Start != "1700000000000000017" || first.End != "1700000000000000066" {
		t.Errorf("unexpected root span: %+v", first)
	}
	actualAttrs := make(map[string]string)
	for _, attr := range first.Attributes {
		actualAttrs[attr.Key] = attr.Value["stringValue"]
	}
	if want := map[string]string{"http.route": "/sandboxes/{id}", "empty": ""}; !reflect.DeepEqual(actualAttrs, want) {
		t.Errorf("attributes = %v, want %v", actualAttrs, want)
	}
	if second.TraceID != first.TraceID || second.SpanID != child.SpanID.String() || second.ParentID == nil || *second.ParentID != first.SpanID || second.Name != "phase" || second.Kind != 1 || second.Status.Code != 2 || second.End != "1700000001000000017" {
		t.Errorf("unexpected child span: %+v", second)
	}
}

func TestOTLPExporterBoundsSnapshotAndFlushesByInterval(t *testing.T) {
	requests := make(chan otlpTestPayload, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p otlpTestPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Error(err)
		}
		requests <- p
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	e := otlpTestOpen(t, OTLPConfig{Endpoint: server.URL, FlushIntervalMs: 5}, "node-agent")
	ctx, _ := otlpTestContext(t)
	attrs := make(map[string]string)
	for i := range 32 {
		attrs["key"+fmt.Sprint(i)] = strings.Repeat("界", 200)
	}
	if e.RecordSpan(ctx, "clock reversed", SpanKindInternal, otlpTestStart, otlpTestStart.Add(-time.Second), StatusOK, nil) {
		t.Fatal("queued an invalid timestamp range")
	}
	if !e.RecordSpan(ctx, strings.Repeat("界", 200), SpanKindInternal, otlpTestStart, otlpTestStart, StatusOK, attrs) {
		t.Fatal("bounded span was not queued")
	}
	p := otlpTestReceive(t, requests)
	if len(p.ResourceSpans) != 1 || len(p.ResourceSpans[0].ScopeSpans) != 1 || len(p.ResourceSpans[0].ScopeSpans[0].Spans) != 1 {
		t.Fatalf("expected one interval-flushed span: %+v", p)
	}
	rs := p.ResourceSpans[0]
	if len(rs.Resource.Attributes) != 1 || rs.Resource.Attributes[0].Value["stringValue"] != "node-agent" {
		t.Errorf("missing fallback service.name: %+v", rs.Resource)
	}
	span := rs.ScopeSpans[0].Spans[0]
	if span.Name != strings.Repeat("界", 85) || !utf8.ValidString(span.Name) || len(span.Attributes) != 16 || span.DroppedAttributes != 16 {
		t.Errorf("name or attribute limits not applied: name length=%d attrs=%d droppedAttrs=%d", len(span.Name), len(span.Attributes), span.DroppedAttributes)
	}
	for _, attr := range span.Attributes {
		value := attr.Value["stringValue"]
		if value != strings.Repeat("界", 85) || !utf8.ValidString(value) {
			t.Errorf("attribute %q was not truncated at a rune boundary: %q", attr.Key, value)
		}
	}
	otlpTestClose(t, e)
	if got := e.DroppedCount(); got != 1 {
		t.Errorf("DroppedCount = %d, want 1", got)
	}
}

func TestOTLPExporterSaturationDropsNewestAndReportsPrometheus(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	delivered := make(chan string, 6)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p otlpTestPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil || len(p.ResourceSpans) != 1 || len(p.ResourceSpans[0].ScopeSpans) != 1 || len(p.ResourceSpans[0].ScopeSpans[0].Spans) != 1 {
			t.Errorf("invalid size-one OTLP batch: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		name := p.ResourceSpans[0].ScopeSpans[0].Spans[0].Name
		if name == "in-flight" {
			close(started)
			<-release
		}
		delivered <- name
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	e := otlpTestOpen(t, OTLPConfig{Endpoint: server.URL, QueueSize: 2, BatchSize: 1}, "controller")
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	ctx, _ := otlpTestContext(t)
	otlpTestRecord(t, e, ctx, "in-flight")
	otlpTestReceive(t, started)
	otlpTestRecord(t, e, ctx, "first")
	otlpTestRecord(t, e, ctx, "second")
	if e.RecordSpan(ctx, "newest", SpanKindInternal, otlpTestStart, otlpTestStart, StatusOK, nil) {
		t.Fatal("full queue did not drop newest")
	}
	close(release)
	otlpTestClose(t, e)
	if e.RecordSpan(ctx, "after-close", SpanKindInternal, otlpTestStart, otlpTestStart, StatusOK, nil) {
		t.Fatal("closed queue accepted a span")
	}
	for _, want := range []string{"in-flight", "first", "second"} {
		if got := otlpTestReceive(t, delivered); got != want {
			t.Errorf("received span %q, want %q", got, want)
		}
	}
	if got := e.DroppedCount(); got != 2 {
		t.Errorf("DroppedCount = %d, want 2", got)
	}
	var metrics bytes.Buffer
	if err := e.WritePrometheus(&metrics); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(metrics.String(), "# TYPE cellglen_otlp_spans_dropped_total counter\ncellglen_otlp_spans_dropped_total 2\n") {
		t.Errorf("unexpected Prometheus exposition: %q", metrics.String())
	}
	if err := e.WritePrometheus(otlpTestFailWriter{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("WritePrometheus writer error = %v", err)
	}
}

type otlpTestFailWriter struct{}

func (otlpTestFailWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestOTLPExporterCollectorResponses(t *testing.T) {
	for _, tc := range []struct {
		name, body        string
		status            int
		chunked, redirect bool
		drops             uint64
	}{
		{name: "success", body: `{}`, status: http.StatusOK},
		{name: "partial string", body: `{"partialSuccess":{"rejectedSpans":"1","errorMessage":"secret echoed by collector"}}`, status: http.StatusOK, drops: 1},
		{name: "partial number", body: `{"partialSuccess":{"rejectedSpans":1}}`, status: http.StatusOK, drops: 1},
		{name: "warning", body: `{"partialSuccess":{"rejectedSpans":"0","errorMessage":"warning"}}`, status: http.StatusOK},
		{name: "invalid ack", body: `{"partialSuccess":{"rejectedSpans":"3"}}`, status: http.StatusOK, drops: 2},
		{name: "invalid JSON", body: `not an OTLP acknowledgement`, status: http.StatusOK, drops: 2},
		{name: "collector unavailable", body: `secret echoed by collector`, status: http.StatusServiceUnavailable, drops: 2},
		{name: "redirect", status: http.StatusTemporaryRedirect, redirect: true, drops: 2},
		{name: "oversized chunked body", body: strings.Repeat(" ", (64<<10)+1), status: http.StatusOK, chunked: true, drops: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests, followed atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/traces" {
					followed.Add(1)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				requests.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "application/json")
				if tc.redirect {
					w.Header().Set("Location", "/must-not-receive-credentials")
				}
				w.WriteHeader(tc.status)
				if tc.chunked {
					w.(http.Flusher).Flush()
				}
				_, _ = io.WriteString(w, tc.body)
			}))
			t.Cleanup(server.Close)
			e := otlpTestOpen(t, OTLPConfig{Endpoint: server.URL, Headers: OTLPHeaders{"Authorization": "Bearer private"}}, "controller")
			ctx, _ := otlpTestContext(t)
			otlpTestRecord(t, e, ctx, "one")
			otlpTestRecord(t, e, ctx, "two")
			otlpTestClose(t, e)
			if got := e.DroppedCount(); got != tc.drops {
				t.Errorf("DroppedCount = %d, want %d", got, tc.drops)
			}
			if got, redirected := requests.Load(), followed.Load(); got != 1 || redirected != 0 {
				t.Errorf("requests = %d, followed redirects = %d", got, redirected)
			}
		})
	}
}

func TestOTLPExporterReusesConnectionAfterCollectorError(t *testing.T) {
	var connections, requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if requests.Add(1) == 1 {
			http.Error(w, "try again later", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.Start()
	t.Cleanup(server.Close)
	e := otlpTestOpen(t, OTLPConfig{Endpoint: server.URL, BatchSize: 1}, "controller")
	ctx, _ := otlpTestContext(t)
	otlpTestRecord(t, e, ctx, "unavailable")
	otlpTestRecord(t, e, ctx, "delivered")
	otlpTestClose(t, e)
	if got, dropped, conns := requests.Load(), e.DroppedCount(), connections.Load(); got != 2 || dropped != 1 || conns != 1 {
		t.Fatalf("requests=%d dropped=%d connections=%d, want 2/1/1", got, dropped, conns)
	}
}

func TestOTLPExporterCancelsCollectorOnCloseAndRequestTimeout(t *testing.T) {
	for _, cancelClose := range []bool{true, false} {
		name := "request deadline"
		if cancelClose {
			name = "canceled close"
		}
		t.Run(name, func(t *testing.T) {
			started, disconnected, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				close(started)
				select {
				case <-r.Context().Done():
					close(disconnected)
				case <-release:
				}
			}))
			t.Cleanup(server.Close)
			e := otlpTestOpen(t, OTLPConfig{Endpoint: server.URL, BatchSize: 1}, "controller")
			defer close(release)
			ctx, _ := otlpTestContext(t)
			otlpTestRecord(t, e, ctx, "stuck response")
			otlpTestReceive(t, started)
			if cancelClose {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				if err := e.Close(ctx); !errors.Is(err, context.Canceled) {
					t.Errorf("Close error = %v, want context.Canceled", err)
				}
			}
			otlpTestReceive(t, disconnected)
			otlpTestClose(t, e)
			if got := e.DroppedCount(); got != 1 {
				t.Errorf("DroppedCount = %d, want 1", got)
			}
		})
	}
}

func TestOTLPConfigValidationAndRedaction(t *testing.T) {
	var nilConfig *OTLPConfig
	var noExporter *OTLPExporter
	if nilConfig.Validate() != nil || noExporter.Close(context.Background()) != nil || noExporter.DroppedCount() != 0 || noExporter.RecordSpan(nil, "ignored", SpanKindServer, time.Time{}, time.Time{}, StatusOK, nil) {
		t.Fatal("nil observability configuration or exporter was not inert")
	}
	if e, err := nilConfig.Open("controller"); e != nil || err != nil {
		t.Fatalf("opening nil config: exporter=%v err=%v", e, err)
	}
	if e, err := NewOTLPExporter(OTLPConfig{Endpoint: "http://not-contacted.invalid", HeadersFile: "/not-opened"}); e != nil || err != nil {
		t.Fatalf("opening disabled config: exporter=%v err=%v", e, err)
	}
	const marker = "secret-redaction-marker"
	for _, tc := range []struct {
		name, input string
	}{
		{"unknown", `{"enabled":true,"` + marker + `":"will-not-appear"}`},
		{"case alias", `{"Endpoint":"http://example.com"}`},
		{"duplicate config field", `{"queueSize":1,"queueSize":2}`},
		{"null config field", `{"serviceName":null}`},
		{"header type", `{"headers":{"Authorization":["` + marker + `"]}}`},
		{"header null", `{"headers":{"Authorization":null}}`},
		{"header control", `{"headers":{"Authorization":"` + marker + `\r\nX-Injected: yes"}}`},
		{"header exact duplicate", `{"headers":{"Authorization":"a","Authorization":"b"}}`},
		{"header mixed case duplicate", `{"headers":{"authorization":"a","Authorization":"b"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg OTLPConfig
			if err := json.Unmarshal([]byte(tc.input), &cfg); err == nil || strings.Contains(err.Error(), marker) {
				t.Fatalf("wanted safe JSON validation error, got %v", err)
			}
		})
	}
	for _, tc := range []struct {
		name string
		edit func(*OTLPConfig)
	}{
		{"missing endpoint", func(c *OTLPConfig) { c.Endpoint = "" }},
		{"endpoint credentials", func(c *OTLPConfig) { c.Endpoint = "http://user:" + marker + "@localhost" }},
		{"endpoint query", func(c *OTLPConfig) { c.Endpoint += "?token=" + marker }},
		{"endpoint fragment", func(c *OTLPConfig) { c.Endpoint += "#" }},
		{"invalid endpoint port", func(c *OTLPConfig) { c.Endpoint += ":65536" }},
		{"unbracketed IPv6", func(c *OTLPConfig) { c.Endpoint = "http://::1" }},
		{"wrong endpoint scheme", func(c *OTLPConfig) { c.Endpoint = "file:///tmp/trace.json" }},
		{"oversized endpoint", func(c *OTLPConfig) { c.Endpoint += "/" + strings.Repeat("x", 2048) }},
		{"unbounded queue", func(c *OTLPConfig) { c.QueueSize = 1 << 30 }},
		{"negative queue", func(c *OTLPConfig) { c.QueueSize = -1 }},
		{"unbounded batch", func(c *OTLPConfig) { c.BatchSize = 1 << 30 }},
		{"negative interval", func(c *OTLPConfig) { c.FlushIntervalMs = -1 }},
		{"unbounded interval", func(c *OTLPConfig) { c.FlushIntervalMs = 1 << 30 }},
		{"unbounded service name", func(c *OTLPConfig) { c.ServiceName = strings.Repeat("n", 2048) }},
		{"service name control", func(c *OTLPConfig) { c.ServiceName = "worker\x00" }},
		{"both header sources", func(c *OTLPConfig) { c.HeadersFile = "/" + marker; c.Headers = OTLPHeaders{"X-Key": marker} }},
		{"relative file", func(c *OTLPConfig) { c.HeadersFile = marker }},
		{"CA on plaintext", func(c *OTLPConfig) { c.CAFile = "/" + marker }},
		{"plaintext credentials", func(c *OTLPConfig) { c.Endpoint = "http://collector.test"; c.Headers = OTLPHeaders{"X-Key": marker} }},
		{"header reserved name", func(c *OTLPConfig) { c.Headers = OTLPHeaders{"content-type": marker} }},
		{"header invalid name", func(c *OTLPConfig) { c.Headers = OTLPHeaders{marker + " bad": "v"} }},
		{"header invalid value", func(c *OTLPConfig) { c.Headers = OTLPHeaders{"Authorization": marker + "\x00"} }},
		{"header case collision", func(c *OTLPConfig) { c.Headers = OTLPHeaders{"Authorization": marker, "authorization": "other"} }},
		{"header budget", func(c *OTLPConfig) {
			c.Headers = make(OTLPHeaders)
			for i := range 8 {
				c.Headers[fmt.Sprintf("X-Foo-%d", i)] = strings.Repeat("v", 4096)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := OTLPConfig{Enabled: true, Endpoint: "http://localhost"}
			tc.edit(&cfg)
			if err := cfg.Validate(); err == nil || strings.Contains(err.Error(), marker) {
				t.Errorf("wanted safe validation error, got %v", err)
			}
		})
	}
	var cfg OTLPConfig
	if err := json.Unmarshal([]byte(`{"enabled":true,"endpoint":"https://example.com/collector","serviceName":"worker","headers":{"Authorization":"`+marker+`"},"queueSize":12,"batchSize":4,"flushIntervalMs":50}`), &cfg); err != nil || cfg.Validate() != nil {
		t.Fatalf("valid JSON configuration rejected: %v", err)
	}
	for _, v := range []any{cfg.Headers, &cfg.Headers, cfg, &cfg, struct{ Config OTLPConfig }{cfg}} {
		for _, format := range []string{"%s", "%v", "%+v", "%#v", "%q", "%x"} {
			if output := fmt.Sprintf(format, v); strings.Contains(output, marker) || strings.Contains(output, "Authorization") {
				t.Errorf("format %s exposed credentials", format)
			}
		}
	}
	var logs bytes.Buffer
	for _, h := range []slog.Handler{slog.NewTextHandler(&logs, nil), slog.NewJSONHandler(&logs, nil)} {
		// A slog Group resolves each member's LogValue; arbitrary JSON objects
		// passed as one slog attribute are instead encoded by encoding/json.
		slog.New(h).Info("trace config", "headers", cfg.Headers, "header_pointer", &cfg.Headers,
			"config", cfg, slog.Group("telemetry", slog.Any("otlp", &cfg)))
	}
	if strings.Contains(logs.String(), marker) || strings.Contains(logs.String(), "Authorization") {
		t.Error("structured log exposed credentials")
	}
}

func TestOTLPExporterHeadersFileAndTLS(t *testing.T) {
	requests := make(chan string, 2)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Header.Get("Authorization")
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	base := t.TempDir()
	caFile := filepath.Join(base, "trust.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0644); err != nil {
		t.Fatal(err)
	}
	headersFile := filepath.Join(base, "headers.json")
	if err := os.WriteFile(headersFile, []byte(`{"authorization":"Bearer file-token"}`), 0400); err != nil {
		t.Fatal(err)
	}
	ctx, _ := otlpTestContext(t)
	untrusted := otlpTestOpen(t, OTLPConfig{Endpoint: server.URL}, "controller")
	otlpTestRecord(t, untrusted, ctx, "untrusted")
	otlpTestClose(t, untrusted)
	if got := untrusted.DroppedCount(); got != 1 {
		t.Errorf("untrusted server: dropped=%d, want 1", got)
	}
	trusted := otlpTestOpen(t, OTLPConfig{Endpoint: server.URL, CAFile: caFile, HeadersFile: headersFile}, "controller")
	otlpTestRecord(t, trusted, ctx, "trusted")
	otlpTestClose(t, trusted)
	if got := trusted.DroppedCount(); got != 0 {
		t.Errorf("trusted server: dropped=%d, want 0", got)
	}
	if got := otlpTestReceive(t, requests); got != "Bearer file-token" {
		t.Error("authorization from the private file was not received")
	}
	if err := os.WriteFile(caFile, []byte("not a PEM certificate"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := OTLPConfig{Enabled: true, Endpoint: server.URL, CAFile: caFile}
	if e, err := cfg.Open("controller"); e != nil || err == nil {
		t.Error("accepted a file without a valid CA certificate")
	}
}

func TestOTLPRejectsUnprotectedOrInvalidHeadersFile(t *testing.T) {
	base := t.TempDir()
	const marker = "secret-file-path-marker"
	secret := filepath.Join(base, marker)
	if err := os.WriteFile(secret, []byte(`{"Authorization":"Bearer token"}`), 0600); err != nil {
		t.Fatal(err)
	}
	public := filepath.Join(base, marker+"-public")
	if err := os.WriteFile(public, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(public, 0644); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(base, marker+"-symlink")
	if err := os.Symlink(secret, symlink); err != nil {
		t.Fatal(err)
	}
	ancestor := filepath.Join(base, marker+"-ancestor")
	if err := os.Symlink(base, ancestor); err != nil {
		t.Fatal(err)
	}
	hardlink := filepath.Join(base, marker+"-hardlink")
	if err := os.Link(secret, hardlink); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(base, marker+"-fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	oversized := filepath.Join(base, marker+"-oversized")
	if err := os.WriteFile(oversized, bytes.Repeat([]byte{' '}, (128<<10)+1), 0600); err != nil {
		t.Fatal(err)
	}
	malformed := filepath.Join(base, marker+"-malformed")
	if err := os.WriteFile(malformed, []byte(`{"Authorization":"`+marker+`\r\n"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{public, symlink, filepath.Join(ancestor, marker), secret, hardlink, fifo, oversized, malformed, base, filepath.Join(base, marker+"-missing")} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			cfg := OTLPConfig{Enabled: true, Endpoint: "https://not-contacted.invalid", HeadersFile: path}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("field-only validation read headersFile: %v", err)
			}
			if e, err := cfg.Open("controller"); e != nil || err == nil || strings.Contains(err.Error(), marker) {
				t.Errorf("wanted safe startup error for invalid headersFile, got %v", err)
			}
		})
	}
}
