package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strconv"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"

	"github.com/cwj2001/cellglen/internal/diagnostics"
)

func parseDiagnosticMetrics(t *testing.T, raw []byte) map[string]*dto.MetricFamily {
	t.Helper()
	var parser expfmt.TextParser
	families, err := parser.TextToMetricFamilies(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	for name, family := range families {
		if family.GetType() != dto.MetricType_GAUGE || family.GetHelp() == "" {
			t.Fatalf("invalid metadata for %s", name)
		}
	}
	return families
}

func diagnosticMetric(t *testing.T, families map[string]*dto.MetricFamily, name string) float64 {
	t.Helper()
	family := families["sandbox_node_"+name]
	if family == nil || len(family.Metric) != 1 {
		t.Fatalf("missing unique metric %s", name)
	}
	return family.Metric[0].GetGauge().GetValue()
}

func TestDiagnosticMetricsHTTPRealSummaryContract(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.create(201)
	instance, err := f.app.owned(context.Background(), created["sandboxID"].(string))
	if err != nil {
		t.Fatal(err)
	}
	id := instance.Owner.NodeID
	probe := installDiagnosticProbe(t, f, id)
	var observed diagnostics.Node
	var query diagnostics.Query
	probe.mutate = func(q diagnostics.Query, n *diagnostics.Node) { query, observed = q, *n }
	base := "/v1/diagnostics/nodes/" + id
	jsonRaw, jsonHeaders := diagnosticHTTP(t, f, base, f.key, 200)
	want, err := json.Marshal(observed)
	if err != nil || !bytes.Equal(jsonRaw, append(want, '\n')) || jsonHeaders.Get("Content-Type") != "application/json" || query.Kind != "summary" {
		t.Fatal("JSON summary encoding or wire query changed")
	}
	{
		before := probe.calls.Load()
		raw, headers := diagnosticHTTP(t, f, base+"/metrics", f.key, 200)
		if probe.calls.Load() != before+1 || query.Kind != "summary" {
			t.Fatal("metrics did not reuse exactly one existing summary read")
		}
		if headers.Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" {
			t.Fatal("metrics content type lost text protocol")
		}
		if headers.Get("Content-Length") != strconv.Itoa(len(raw)) {
			t.Fatal("scrape lost complete fixed-length framing")
		}
		families := parseDiagnosticMetrics(t, raw)
		if diagnosticMetric(t, families, "diagnostic_observed_timestamp_seconds") <= 0 {
			t.Fatal("real observation timestamp absent")
		}
		if observed.Capacity == nil && families["sandbox_node_memory_available_bytes"] != nil {
			t.Fatal("missing capacity became free space")
		}
		for _, secret := range []string{instance.ID, instance.AccessToken, instance.Owner.Incarnation, f.key} {
			if strings.Contains(string(raw), secret) {
				t.Fatal("scrape exported private or high-cardinality identity")
			}
		}
	}
	if err := f.app.policy.Close(); err != nil {
		t.Fatal(err)
	}
	diagnosticHTTP(t, f, base+"/metrics", f.key, 200)
	// JSON remains the normal validated summary after exercising the text route.
	jsonRaw, _ = diagnosticHTTP(t, f, base, f.key, 200)
	want, err = json.Marshal(observed)
	if err != nil || !bytes.Equal(jsonRaw, append(want, '\n')) {
		t.Fatal("metrics altered subsequent JSON projection")
	}
}

func TestFleetDiagnosticMetricsHTTPSelectsCurrentUnfencedNodes(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 3, 1)
	probe := installDiagnosticProbe(t, f, "node-b")
	const path = "/v1/diagnostics/nodes/metrics"
	diagnosticHTTP(t, f, path+"?nodeId=node-b", f.key, http.StatusBadRequest)
	if probe.calls.Load() != 0 {
		t.Fatal("malformed aggregate scrape reached a node")
	}
	raw, headers := diagnosticHTTP(t, f, path, f.key, http.StatusOK)
	if headers.Get("Content-Length") != strconv.Itoa(len(raw)) {
		t.Fatal("aggregate scrape lost fixed-length framing")
	}
	families := parseDiagnosticMetrics(t, raw)
	byNode := func(name string) map[string]float64 {
		t.Helper()
		out := make(map[string]float64)
		family := families["sandbox_node_"+name]
		if family == nil {
			t.Fatalf("missing metric family %s", name)
		}
		for _, sample := range family.Metric {
			if len(sample.Label) != 1 || sample.Label[0].GetName() != "node_id" {
				t.Fatalf("expected only a pinned node ID label for %s", name)
			}
			id := sample.Label[0].GetValue()
			if _, duplicate := out[id]; duplicate {
				t.Fatalf("duplicate sample for %s", id)
			}
			out[id] = sample.GetGauge().GetValue()
		}
		return out
	}
	if timestamps := byNode("diagnostic_observed_timestamp_seconds"); len(timestamps) != 3 || timestamps["node-a"] <= 0 || timestamps["node-b"] <= 0 || timestamps["node-c"] <= 0 {
		t.Fatalf("aggregate lost observations: %v", timestamps)
	}
	for name := range families {
		if bytes.Count(raw, []byte("# HELP "+name+" ")) != 1 || bytes.Count(raw, []byte("# TYPE "+name+" ")) != 1 {
			t.Fatalf("duplicate metadata for %s", name)
		}
	}

	probe.mutate = func(_ diagnostics.Query, n *diagnostics.Node) { n.Owner.Incarnation = "wrong-owner" }
	fenced := installDiagnosticProbe(t, f, "node-c")
	f.app.router.mu.Lock()
	f.app.router.byID["node-c"].registryFencedAt = time.Now()
	f.app.router.mu.Unlock()
	raw, _ = diagnosticHTTP(t, f, path, f.key, http.StatusOK)
	families = parseDiagnosticMetrics(t, raw)
	success := byNode("diagnostic_scrape_success")
	b, hasB := success["node-b"]
	if len(success) != 2 || success["node-a"] != 1 || !hasB || b != 0 || fenced.calls.Load() != 0 {
		t.Fatalf("invalid or fenced owner treated as successful: %v", success)
	}
	if timestamps := byNode("diagnostic_observed_timestamp_seconds"); len(timestamps) != 1 || timestamps["node-a"] <= 0 {
		t.Fatalf("unvalidated owner observations were exported: %v", timestamps)
	}
	if bytes.Contains(raw, []byte("wrong-owner")) {
		t.Fatal("scrape exported private incarnation")
	}
}

func TestDiagnosticMetricsHTTPDenialsAndOwnerValidation(t *testing.T) {
	f := newControllerHTTPFixture(t)
	id := f.heartbeats[0].ID
	probe := installDiagnosticProbe(t, f, id)
	base := "/v1/diagnostics/nodes/" + id + "/metrics"
	for _, key := range []string{"", "wrong-key"} {
		diagnosticHTTP(t, f, base, key, 401)
	}
	f.request(f.nodeClients[0], "GET", base, "", map[string]string{"X-API-KEY": ""}, 401)
	for _, query := range []string{"?limit=1", "?cursor=x", "?key=x", "?stagingVersion=2", "?stagingVersion=01", "?stagingVersion=1&stagingVersion=1", "?stagingVersion=1&limit=1", "?unknown=x", "?stagingVersion=%FF", "?stagingVersion=1;key=x"} {
		diagnosticHTTP(t, f, base+query, f.key, 400)
	}
	diagnosticHTTP(t, f, "/v1/diagnostics/nodes/missing/metrics", f.key, 404)
	if probe.calls.Load() != 0 {
		t.Fatal("denied or malformed query reached a node")
	}
	f.app.router.mu.Lock()
	node := f.app.router.byID[id]
	node.info.Diagnostics = false
	f.app.router.mu.Unlock()
	diagnosticHTTP(t, f, base, f.key, 501)
	f.app.router.mu.Lock()
	node.info.Diagnostics, node.capabilityObserved = true, false
	f.app.router.mu.Unlock()
	diagnosticHTTP(t, f, base, f.key, 503)
	f.app.router.mu.Lock()
	node.capabilityObserved = true
	f.app.router.mu.Unlock()
	diagnosticHTTP(t, f, base+"?stagingVersion=1", f.key, 400)
	if probe.calls.Load() != 0 {
		t.Fatal("unsupported observation dispatched diagnostics")
	}
	diagnosticHTTP(t, f, base, f.key, 200)
	for _, mutation := range []func(diagnostics.Query, *diagnostics.Node){
		func(_ diagnostics.Query, n *diagnostics.Node) { n.Owner.Generation++ },
		func(_ diagnostics.Query, n *diagnostics.Node) { n.Owner.Incarnation = "another-birth" },
		func(_ diagnostics.Query, n *diagnostics.Node) { n.Availability = "private-error-text" },
		func(_ diagnostics.Query, n *diagnostics.Node) { n.ObservedAt = time.Time{} },
	} {
		probe.mutate = mutation
		raw, headers := diagnosticHTTP(t, f, base, f.key, 503)
		if strings.Contains(string(raw), "# HELP") || strings.Contains(string(raw), "private-error-text") || strings.Contains(headers.Get("Content-Type"), "version=0.0.4") {
			t.Fatal("invalid observation committed a partial successful scrape")
		}
	}
}

func TestDiagnosticMetricsHTTPPartialAndStaleNeverAdvertiseFreeCapacity(t *testing.T) {
	f := newControllerHTTPFixture(t)
	probe := installDiagnosticProbe(t, f, "node-a")
	for _, state := range []string{"missing", "stale", "shrunk", "available"} {
		t.Run(state, func(t *testing.T) {
			probe.mutate = func(_ diagnostics.Query, n *diagnostics.Node) {
				// Fault injection only follows a successful real SQLite/mTLS read.
				n.Availability, n.ReasonCode = "partial", "resource_missing"
				n.Capacity = nil
				if state == "missing" {
					return
				}
				tracked := 0
				n.Capacity = &diagnostics.Capacity{Availability: "partial", ObservedAt: time.Unix(1700000000, 0), MemoryPolicy: "guaranteed", TrackedResidents: &tracked, MemoryPoolBytes: 4096, AvailableMemoryBytes: 2048, Unsupported: []string{"disk", "io", "processes", "file_descriptors", "network"}}
				switch state {
				case "stale":
					n.ReasonCode, n.Capacity.ReasonCode, n.Capacity.Stale = "resource_stale", "resource_stale", true
				case "shrunk":
					n.ReasonCode, n.Capacity.ReasonCode = "memory_limit_shrank", "memory_limit_shrank"
				case "available":
					n.Availability, n.ReasonCode, n.Capacity.Availability = "available", "", "available"
				}
			}
			raw, _ := diagnosticHTTP(t, f, "/v1/diagnostics/nodes/node-a/metrics", f.key, 200)
			families := parseDiagnosticMetrics(t, raw)
			if state == "available" {
				if diagnosticMetric(t, families, "memory_available_bytes") != 2048 {
					t.Fatal("known free capacity lost")
				}
			} else if families["sandbox_node_memory_available_bytes"] != nil || families["sandbox_node_cpu_available_millicores"] != nil || families["sandbox_node_startup_waiters"] != nil {
				t.Fatal("partial capacity advertised unknown numeric zero or free space")
			}
			if state == "missing" {
				if families["sandbox_node_capacity_observed_timestamp_seconds"] != nil || families["sandbox_node_capacity_stale"] != nil || families["sandbox_node_tracked_residents"] != nil {
					t.Fatal("absent frame synthesized timestamp, stale state or count")
				}
			} else {
				if diagnosticMetric(t, families, "capacity_observed_timestamp_seconds") != 1700000000 || diagnosticMetric(t, families, "tracked_residents") != 0 {
					t.Fatal("independently known frame/count lost")
				}
				want := float64(0)
				if state == "stale" {
					want = 1
				}
				if diagnosticMetric(t, families, "capacity_stale") != want {
					t.Fatal("stale frame looked fresh")
				}
			}
		})
	}
}

func TestDiagnosticMetricsHTTPMixedSlotsCancellationAndRelease(t *testing.T) {
	f := newControllerHTTPFixture(t)
	probe := installDiagnosticProbe(t, f, "node-a")
	release := make(chan struct{})
	defer close(release)
	probe.entered, probe.hold = make(chan struct{}, diagnosticConcurrency), release
	type outcome struct {
		status int
		err    error
	}
	finished := make(chan outcome, diagnosticConcurrency)
	contexts := make([]context.CancelFunc, 0, diagnosticConcurrency)
	defer func() {
		for _, cancel := range contexts {
			cancel()
		}
	}()
	for i := range diagnosticConcurrency {
		ctx, cancel := context.WithCancel(context.Background())
		contexts = append(contexts, cancel)
		path := "/v1/diagnostics/nodes/node-a"
		if i%2 == 0 {
			path += "/metrics"
		}
		r, err := http.NewRequestWithContext(ctx, "GET", f.server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("X-API-KEY", f.key)
		go func() {
			response, err := f.public.Do(r)
			if err != nil {
				finished <- outcome{err: err}
				return
			}
			_, err = io.Copy(io.Discard, response.Body)
			response.Body.Close()
			finished <- outcome{status: response.StatusCode, err: err}
		}()
		// Establish each real request at the held node boundary before the next.
		select {
		case <-probe.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("diagnostic did not acquire a shared slot")
		}
	}
	for _, path := range []string{"/v1/diagnostics/nodes/node-a", "/v1/diagnostics/nodes/node-a/metrics", "/v1/diagnostics/nodes/metrics"} {
		before := probe.calls.Load()
		diagnosticHTTP(t, f, path, f.key, 503)
		if probe.calls.Load() != before {
			t.Fatal("overload queued or reached backend")
		}
	}
	// Cancel one admitted metrics request. Its delegation must observe the same
	// cancellation and release the slot while all the other reads remain held.
	contexts[0]()
	select {
	case result := <-finished:
		if !errors.Is(result.err, context.Canceled) {
			t.Fatalf("cancellation result: %+v", result)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled scrape did not return")
	}
	// The HTTP client can return before the server unwinds. Wait for that exact
	// cancellation, not by retrying a scrape or weakening the production bound.
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for len(f.app.diagnosticSlots) != diagnosticConcurrency-1 {
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatal("canceled scrape retained its slot")
		}
	}
	// Drain successful real node reads serially to avoid its separate fail-fast
	// authority lock obscuring the controller's shared admission invariant.
	for range diagnosticConcurrency - 1 {
		select {
		case release <- struct{}{}:
		case <-time.After(2 * time.Second):
			t.Fatal("held read was not waiting")
		}
		select {
		case result := <-finished:
			if result.err != nil || result.status != 200 {
				t.Fatalf("released read: %+v", result)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("released read did not finish")
		}
	}
	probe.hold, probe.entered = nil, nil
	diagnosticHTTP(t, f, "/v1/diagnostics/nodes/node-a/metrics", f.key, 200)
	diagnosticHTTP(t, f, "/v1/diagnostics/nodes/node-a", f.key, 200)
	if len(f.app.diagnosticSlots) != 0 || probe.budget.Load() <= 0 || probe.budget.Load() > int64(diagnosticTimeout) {
		t.Fatal("scrape leaked a slot or lost the processing deadline")
	}
}

func TestDiagnosticMetricsHTTPUnsupportedWriterRefusesBeforeSuccess(t *testing.T) {
	f := newControllerHTTPFixture(t)
	request := httptest.NewRequest("GET", "/v1/diagnostics/nodes/node-a/metrics", nil)
	request.Header.Set("X-API-KEY", f.key)
	response := httptest.NewRecorder() // Deliberately has no write-deadline support.
	f.app.ServeHTTP(response, request)
	if response.Code != 503 || strings.Contains(response.Body.String(), "# HELP") || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("unbounded writer received a successful scrape")
	}
	// Existing JSON behavior must not acquire the new writer requirement.
	request = httptest.NewRequest("GET", "/v1/diagnostics/nodes/node-a", nil)
	request.Header.Set("X-API-KEY", f.key)
	response = httptest.NewRecorder()
	f.app.ServeHTTP(response, request)
	if response.Code != 200 || !json.Valid(response.Body.Bytes()) {
		t.Fatal("metrics deadline requirement changed JSON compatibility")
	}
}

type diagnosticMetricsDeadlineWriter struct {
	*httptest.ResponseRecorder
	deadlines      []time.Time
	failSet        bool
	failWrite      bool
	failFlush      bool
	unboundedFlush bool
}

func (w *diagnosticMetricsDeadlineWriter) SetWriteDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	if w.failSet {
		return errors.New("deadline unavailable")
	}
	return nil
}

func (w *diagnosticMetricsDeadlineWriter) Write(raw []byte) (int, error) {
	if w.failWrite {
		return 0, errors.New("write deadline exceeded")
	}
	return w.ResponseRecorder.Write(raw)
}

func (w *diagnosticMetricsDeadlineWriter) FlushError() error {
	w.unboundedFlush = len(w.deadlines) == 0 || w.deadlines[len(w.deadlines)-1].IsZero()
	if w.failFlush {
		return errors.New("flush deadline exceeded")
	}
	w.ResponseRecorder.Flush()
	return nil
}

func TestDiagnosticMetricsResponseDeadlineFlushAndAbort(t *testing.T) {
	f := newControllerHTTPFixture(t)
	for _, fault := range []string{"none", "set", "write", "flush"} {
		t.Run(fault, func(t *testing.T) {
			w := &diagnosticMetricsDeadlineWriter{ResponseRecorder: httptest.NewRecorder(), failSet: fault == "set", failWrite: fault == "write", failFlush: fault == "flush"}
			r := httptest.NewRequest("GET", "/v1/diagnostics/nodes/node-a/metrics", nil)
			r.Header.Set("X-API-KEY", f.key)
			started := time.Now()
			var aborted any
			func() {
				defer func() { aborted = recover() }()
				f.app.ServeHTTP(w, r)
			}()
			if len(w.deadlines) == 0 || !w.deadlines[0].After(started) || w.deadlines[0].After(time.Now().Add(diagnosticTimeout)) {
				t.Fatal("response write has no finite inherited deadline")
			}
			if fault == "set" {
				if w.Code != 503 || strings.Contains(w.Body.String(), "# HELP") || aborted != nil {
					t.Fatal("failed deadline setup committed a scrape")
				}
				return
			}
			if len(w.deadlines) != 2 || !w.deadlines[1].IsZero() || w.unboundedFlush {
				t.Fatal("response flush escaped its deadline or deadline was not reset")
			}
			if fault == "none" {
				if aborted != nil || w.Code != 200 || !w.Flushed {
					t.Fatal("successful bounded scrape did not flush")
				}
				parseDiagnosticMetrics(t, w.Body.Bytes())
			} else if aborted != http.ErrAbortHandler {
				t.Fatal("failed response allowed normal completion after clearing its deadline")
			}
		})
	}
}

func (w *diagnosticMetricsDeadlineWriter) WriteString(text string) (int, error) {
	return w.Write([]byte(text))
}

func TestDiagnosticMetricsHTTP1RejectsWithheldRequestBodyBeforeNodeRead(t *testing.T) {
	f := newControllerHTTPFixture(t)
	probe := installDiagnosticProbe(t, f, "node-a")
	transport, ok := f.public.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		t.Fatal("fixture has no trusted public TLS configuration")
	}
	publicTLS := transport.TLSClientConfig.Clone()
	publicTLS.NextProtos = []string{"http/1.1"}
	if publicTLS.InsecureSkipVerify {
		t.Fatal("raw HTTP/1 regression requires verified server TLS")
	}
	for _, framing := range []struct {
		name     string
		header   string
		body     string
		pipeline bool
	}{
		{"content_length", "Content-Length: 1\r\n", "", false},
		{"chunked", "Transfer-Encoding: chunked\r\n", "", false},
		{"remaining_content_length", "Content-Length: 2\r\n", "x", false},
		{"remaining_chunk", "Transfer-Encoding: chunked\r\n", "2\r\nx", false},
		{"pipelined_after_body", "Content-Length: 1\r\n", "x", true},
	} {
		t.Run(framing.name, func(t *testing.T) {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", f.server.Listener.Addr().String(), publicTLS.Clone())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			before := probe.calls.Load()
			// Leave a declared byte/chunk unfinished, or append a complete
			// pipelined request after the refused body. Neither may trigger
			// body draining or another handler. Never log management headers.
			request := "GET /v1/diagnostics/nodes/node-a/metrics HTTP/1.1\r\nHost: controller.test\r\nX-API-KEY: " + f.key + "\r\n" + framing.header + "\r\n" + framing.body
			if framing.pipeline {
				request += "GET /v1/diagnostics/nodes/node-a HTTP/1.1\r\nHost: controller.test\r\nX-API-KEY: " + f.key + "\r\n\r\n"
			}
			if _, err := io.WriteString(conn, request); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatalf("withheld request body prevented prompt metrics refusal: %v", err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(io.LimitReader(response.Body, diagnostics.MaxResponseBytes+1))
			if err != nil || response.StatusCode != http.StatusBadRequest || len(body) > diagnostics.MaxResponseBytes || !response.Close || response.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("body-bearing scrape was not safely refused: status=%d close=%v bytes=%d err=%v", response.StatusCode, response.Close, len(body), err)
			}
			if probe.calls.Load() != before {
				t.Fatal("body-bearing scrape reached the node before refusal")
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatalf("refused body connection did not close before later request bytes: %v", err)
			}
			if probe.calls.Load() != before || len(f.app.diagnosticSlots) != 0 {
				t.Fatal("remaining-body finalization or pipelined bytes acquired diagnostic work")
			}
		})
	}
	// The rejected connections must not prevent an ordinary authenticated read.
	diagnosticHTTP(t, f, "/v1/diagnostics/nodes/node-a/metrics", f.key, 200)
}

func TestDiagnosticMetricsHTTP2BoundsStreamFinalization(t *testing.T) {
	f := newControllerHTTPFixture(t)
	finalize := make(chan struct{})
	flushed := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.app.ServeHTTP(w, r)
		if r.Header.Get("X-Test-Hold-Finalization") == "1" {
			close(flushed)
			// The body is flushed, but net/http has not yet marked handlerDone
			// or sent END_STREAM. Hold this boundary to expose the stream
			// deadline at the consumer, not merely its setter calls.
			<-finalize
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	defer close(finalize)
	ctx, cancel := context.WithTimeout(context.Background(), diagnosticTimeout+2*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/v1/diagnostics/nodes/node-a/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-API-KEY", f.key)
	request.Header.Set("X-Test-Hold-Finalization", "1")
	var firstConn net.Conn
	request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { firstConn = info.Conn },
	}))
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.ProtoMajor != 2 || response.StatusCode != http.StatusOK {
		t.Fatalf("expected actual successful HTTP/2 scrape, got %s status=%d", response.Proto, response.StatusCode)
	}
	select {
	case <-flushed:
	case <-ctx.Done():
		t.Fatal("metrics body did not reach the HTTP/2 finalization boundary")
	}
	checkSibling := func() {
		t.Helper()
		siblingCtx, siblingCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer siblingCancel()
		sibling, err := http.NewRequestWithContext(siblingCtx, http.MethodGet, server.URL+"/v1/diagnostics/nodes/node-a/metrics", nil)
		if err != nil {
			t.Fatal(err)
		}
		sibling.Header.Set("X-API-KEY", f.key)
		var siblingConn net.Conn
		sibling = sibling.WithContext(httptrace.WithClientTrace(sibling.Context(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { siblingConn = info.Conn },
		}))
		result, err := server.Client().Do(sibling)
		if err != nil {
			t.Fatal(err)
		}
		defer result.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(result.Body, diagnostics.MaxResponseBytes+1))
		if err != nil || result.StatusCode != http.StatusOK || result.ProtoMajor != 2 || firstConn == nil || siblingConn != firstConn {
			t.Fatalf("unrelated stream did not complete on the same HTTP/2 connection: status=%d proto=%s sameConnection=%v err=%v", result.StatusCode, result.Proto, siblingConn == firstConn, err)
		}
		parseDiagnosticMetrics(t, raw)
	}
	checkSibling()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, diagnostics.MaxResponseBytes+1))
	if ctx.Err() != nil {
		t.Fatal("HTTP/2 response completion escaped its server-side deadline; only the client's longer timeout ended the stream")
	}
	if readErr == nil {
		t.Fatal("HTTP/2 stream completed normally while END_STREAM finalization was held")
	}
	if len(body) > diagnostics.MaxResponseBytes {
		t.Fatal("HTTP/2 scrape exceeded its response byte bound")
	}
	parseDiagnosticMetrics(t, body)
	checkSibling()
}
