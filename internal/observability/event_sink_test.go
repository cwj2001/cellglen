package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type eventSinkTestBackend struct {
	write   func(context.Context, []RuntimeEvent) error
	closeFn func() error
}

func (b eventSinkTestBackend) Write(ctx context.Context, batch []RuntimeEvent) error {
	return b.write(ctx, batch)
}

func (b eventSinkTestBackend) Close() error {
	if b.closeFn != nil {
		return b.closeFn()
	}
	return nil
}

func TestAsyncEventSinkEmitNeverWaitsForBackend(t *testing.T) {
	const capacity, overflow = 8, 1000
	started, release := make(chan struct{}), make(chan struct{})
	backend := eventSinkTestBackend{write: func(_ context.Context, batch []RuntimeEvent) error {
		if batch[0].SandboxID == "block" {
			close(started)
			<-release
		}
		return nil
	}}
	sink := NewAsyncEventSink(backend, AsyncSinkOptions{QueueSize: capacity, BatchSize: 1})
	var metrics REDMetrics
	metrics.SetEventSink(sink)
	if got := sampleValue(t, renderRED(t, &metrics), "cellglen_event_sink_dropped_total"); got != "0" {
		t.Fatalf("initial dropped count = %s", got)
	}
	defer func() {
		close(release)
		if err := sink.Close(t.Context()); err != nil {
			t.Error(err)
		}
	}()
	if !sink.Emit(RuntimeEvent{Type: EventSandboxCreated, SandboxID: "block"}) {
		t.Fatal("first event rejected")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("backend did not receive the first event")
	}

	// The in-flight write cannot consume any of the following events.
	result := make(chan int, 1)
	go func() {
		accepted := 0
		for range capacity + overflow {
			if sink.Emit(RuntimeEvent{Type: EventSandboxCreated}) {
				accepted++
			}
		}
		result <- accepted
	}()
	select {
	case accepted := <-result:
		if dropped := sink.DroppedCount(); accepted != capacity || dropped != overflow {
			t.Fatalf("accepted %d, dropped %d; want %d, %d", accepted, dropped, capacity, overflow)
		}
		if got := sampleValue(t, renderRED(t, &metrics), "cellglen_event_sink_dropped_total"); got != strconv.Itoa(overflow) {
			t.Fatalf("scrape missed queue overflow: %s", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Emit blocked behind a stalled write")
	}
}

func TestAsyncEventSinkCloseDrainsInOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var got []RuntimeEvent
		var closes, countAtClose int
		closeErr := errors.New("sync failed")
		backend := eventSinkTestBackend{
			write: func(_ context.Context, batch []RuntimeEvent) error {
				<-release
				got = append(got, batch...)
				return nil
			},
			closeFn: func() error {
				closes++
				countAtClose = len(got)
				return closeErr
			},
		}
		sink := NewAsyncEventSink(backend, AsyncSinkOptions{QueueSize: 5, BatchSize: 2, FlushInterval: time.Hour})
		want := []RuntimeEvent{
			{Type: EventSandboxCreated, Time: time.Now().Add(-time.Hour)},
			{Type: EventSandboxSuspended},
			{Type: EventSandboxResumed},
			{Type: EventEgressAudit, Egress: &EgressAuditInfo{Host: "original"}},
			{Type: EventSandboxDeleted},
		}
		for i := range want {
			want[i].EventID = strconv.Itoa(i)
			ev := want[i]
			if !sink.Emit(ev) {
				t.Errorf("event %d rejected", i)
			}
			if ev.Time.IsZero() {
				want[i].Time = time.Now().UTC()
			}
		}
		// Reusing caller-owned metadata must not change an accepted event.
		want[3].Egress.Host = "changed"
		want[3].Egress = &EgressAuditInfo{Host: "original"}
		closed := make(chan error, 1)
		go func() { closed <- sink.Close(t.Context()) }()
		synctest.Wait()
		if sink.Emit(RuntimeEvent{}) {
			t.Error("accepted an event during shutdown")
		}
		close(release)
		if err := <-closed; !errors.Is(err, closeErr) {
			t.Fatalf("Close returned %v, want %v", err, closeErr)
		}
		expired, cancel := context.WithCancel(t.Context())
		cancel()
		if err := sink.Close(expired); !errors.Is(err, closeErr) {
			t.Errorf("second Close returned %v, want %v", err, closeErr)
		}
		if closes != 1 || countAtClose != len(want) || !reflect.DeepEqual(got, want) {
			t.Fatalf("closed %d times after %d events; got %+v, want %+v", closes, countAtClose, got, want)
		}
		if sink.Emit(RuntimeEvent{}) || sink.DroppedCount() != 2 {
			t.Fatalf("expected two shutdown rejections, got %d", sink.DroppedCount())
		}
	})
}

func TestAsyncEventSinkCloseDeadlineCancelsInFlightWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		var writeErr error
		backend := eventSinkTestBackend{write: func(ctx context.Context, _ []RuntimeEvent) error {
			close(started)
			<-ctx.Done()
			writeErr = ctx.Err()
			<-release // Close must return even if the backend is slow to exit.
			return writeErr
		}}
		sink := NewAsyncEventSink(backend, AsyncSinkOptions{BatchSize: 1})
		sink.Emit(RuntimeEvent{Type: EventSandboxCreated})
		<-started
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := sink.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Close returned %v, want deadline exceeded", err)
		}
		synctest.Wait()
		if !errors.Is(writeErr, context.Canceled) {
			t.Errorf("in-flight write context error = %v, want cancellation", writeErr)
		}
		close(release)
		if err := sink.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestAsyncEventSinkConcurrentEmitAndClose(t *testing.T) {
	const producers, attempts = 16, 256
	var accepted atomic.Uint64
	var written, closes int
	backend := eventSinkTestBackend{
		write: func(_ context.Context, batch []RuntimeEvent) error {
			written += len(batch)
			return nil
		},
		closeFn: func() error { closes++; return nil },
	}
	sink := NewAsyncEventSink(backend, AsyncSinkOptions{QueueSize: 32, BatchSize: 7})
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range producers {
		wg.Go(func() {
			<-start
			for range attempts {
				if sink.Emit(RuntimeEvent{Type: EventVolumeAttached}) {
					accepted.Add(1)
				}
			}
		})
	}
	for range 4 {
		wg.Go(func() {
			<-start
			if err := sink.Close(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
	if closes != 1 || uint64(written) != accepted.Load() || uint64(written)+sink.DroppedCount() != producers*attempts {
		t.Fatalf("closes=%d accepted=%d written=%d dropped=%d", closes, accepted.Load(), written, sink.DroppedCount())
	}
}

func TestAsyncEventSinkBatchSizeAndInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		type write struct {
			size int
			at   time.Duration
		}
		start := time.Now()
		var writes []write
		backend := eventSinkTestBackend{write: func(_ context.Context, batch []RuntimeEvent) error {
			writes = append(writes, write{len(batch), time.Since(start)})
			return nil
		}}
		sink := NewAsyncEventSink(backend, AsyncSinkOptions{BatchSize: 2, FlushInterval: time.Minute})
		sink.Emit(RuntimeEvent{Type: EventSandboxCreated})
		sink.Emit(RuntimeEvent{Type: EventSandboxSuspended})
		sink.Emit(RuntimeEvent{Type: EventSandboxResumed})
		// Advance virtual time past the timer flush so a Close flush is distinguishable.
		time.Sleep(2 * time.Minute)
		if err := sink.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		if want := []write{{2, 0}, {1, time.Minute}}; !slices.Equal(writes, want) {
			t.Fatalf("batch sizes and times: got %v, want %v", writes, want)
		}
	})
}

func TestAsyncEventSinkOnError(t *testing.T) {
	failure := errors.New("write failed")
	var calls int
	var reported []error
	backend := eventSinkTestBackend{write: func(context.Context, []RuntimeEvent) error {
		calls++
		if calls == 1 {
			return failure
		}
		return nil
	}}
	sink := NewAsyncEventSink(backend, AsyncSinkOptions{
		BatchSize: 1,
		OnError:   func(err error) { reported = append(reported, err) },
	})
	sink.Emit(RuntimeEvent{Type: EventVolumeAttached})
	sink.Emit(RuntimeEvent{Type: EventVolumeDetached})
	if err := sink.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(reported) != 1 || !errors.Is(reported[0], failure) {
		t.Fatalf("writes=%d errors=%v, want two writes and one failure", calls, reported)
	}
}

func TestJSONLFileBackendAppendAndRotate(t *testing.T) {
	events := make([]RuntimeEvent, 9)
	for i := range events {
		events[i] = RuntimeEvent{Type: EventSandboxCreated, Time: time.Unix(123, 0).UTC(), SandboxID: strconv.Itoa(i)}
	}
	first, err := json.Marshal(events[0])
	if err != nil {
		t.Fatal(err)
	}
	first = append(first, '\n')
	twoLines := int64(2 * len(first))
	for _, tc := range []struct {
		name       string
		maxBytes   int64
		maxBackups int
		want       [][]string // current file, .1, .2, ...
	}{
		{"bounded", twoLines, 2, [][]string{{"8"}, {"6", "7"}, {"4", "5"}}},
		{"truncate", twoLines, 0, [][]string{{"8"}}},
		{"oversized", 1, 1, [][]string{{"8"}, {"7"}}},
		{"append", 0, 0, [][]string{{"0", "1", "2", "3", "4", "5", "6", "7", "8"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "events.jsonl")
			if err := os.WriteFile(path, first, 0o644); err != nil {
				t.Fatal(err)
			}
			backend, err := NewJSONLFileBackend(path, tc.maxBytes, tc.maxBackups)
			if err != nil {
				t.Fatal(err)
			}
			if err := backend.Write(t.Context(), events[1:]); err != nil {
				t.Error(err)
			}
			if err := backend.Close(); err != nil {
				t.Fatal(err)
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != len(tc.want) {
				t.Fatalf("directory contents %v, error %v; want %d files", files, err, len(tc.want))
			}
			for i, want := range tc.want {
				name := path
				if i > 0 {
					name += "." + strconv.Itoa(i)
				}
				info, err := os.Stat(name)
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != 0o600 {
					t.Errorf("%s permissions: %o", name, info.Mode().Perm())
				}
				data, err := os.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				lines := bytes.Split(data, []byte{'\n'})
				if len(lines) != len(want)+1 || len(lines[len(want)]) != 0 {
					t.Fatalf("%s: want %d newline-terminated records, got %q", name, len(want), data)
				}
				for j, id := range want {
					var ev RuntimeEvent
					if err := json.Unmarshal(lines[j], &ev); err != nil || ev.SandboxID != id || ev.Type != EventSandboxCreated {
						t.Errorf("%s line %d: got %+v (%v), want creation of %s", name, j+1, ev, err, id)
					}
				}
			}
		})
	}
}

func TestHTTPBatchBackendPayloadAndHeaders(t *testing.T) {
	var want any
	if err := json.Unmarshal([]byte(`{"events":[
		{"type":"egress.audit","time":"2026-01-02T03:04:05Z","sandboxID":"s","nodeID":"n","templateID":"t",
		 "egress":{"host":"example.org","method":"GET","route":"direct","status":403,"allowed":false,"bytesSent":10,"bytesReceived":20},
		 "resources":{"vcpus":2,"memoryMB":512,"diskMB":4096,"cpuTimeMs":30,"netRxBytes":40,"netTxBytes":50}},
		{"type":"volume.attached","time":"2026-01-02T03:04:05Z","sandboxID":"s","volumeID":"v"}
	]}`), &want); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Source") != "runtime" {
			t.Errorf("unexpected request: %s %v", r.Method, r.Header)
		}
		var got any
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("got %v (%v), want %v", got, err, want)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	headers := http.Header{"X-Source": {"runtime"}}
	backend := NewHTTPBatchBackend(server.URL, server.Client(), headers)
	headers.Set("X-Source", "changed")
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	err := backend.Write(t.Context(), []RuntimeEvent{
		{
			Type: EventEgressAudit, Time: at, SandboxID: "s", NodeID: "n", TemplateID: "t",
			Egress:    &EgressAuditInfo{Host: "example.org", Method: "GET", Route: "direct", Status: 403, BytesSent: 10, BytesReceived: 20},
			Resources: ResourceCounters{VCPUs: 2, MemoryMB: 512, DiskMB: 4096, CPUTimeMs: 30, NetRxBytes: 40, NetTxBytes: 50},
		},
		{Type: EventVolumeAttached, Time: at, SandboxID: "s", VolumeID: "v"},
	})
	if err != nil || requests.Load() != 1 {
		t.Fatalf("requests=%d error=%v", requests.Load(), err)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPExportSecurityValidatesCredentialBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, endpoint, headersFile, caFile string
		valid                               bool
	}{
		{"legacy plaintext", "http://events.example.test/ingest?route=events", "", "", true},
		{"external plaintext headers", "http://events.example.test/ingest", "/run/headers.json", "", false},
		{"loopback headers", "http://[::1]:8080/ingest", "/run/headers.json", "", true},
		{"plaintext CA", "http://127.0.0.1/ingest", "", "/run/ca.pem", false},
		{"relative path", "https://events.example.test/ingest", "headers.json", "", false},
		{"path traversal", "https://events.example.test/ingest", "", "/run/../ca.pem", false},
		{"no endpoint", "", "/run/headers.json", "", false},
		{"valid HTTPS files need not exist yet", "https://events.example.test/ingest", "/run/headers.json", "/run/ca.pem", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateHTTPExportSecurity(tc.endpoint, tc.headersFile, tc.caFile); (err == nil) != tc.valid {
				t.Fatalf("want valid=%t, got %v", tc.valid, err)
			}
		})
	}
}

func TestCredentialedHTTPBatchBackendUsesCustomCAAndDoesNotFollowRedirects(t *testing.T) {
	var delivered atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer private-events" {
			t.Error("expected authenticated event POST")
		}
		switch r.URL.Path {
		case "/events":
			delivered.Add(1)
			w.WriteHeader(http.StatusAccepted)
		case "/redirect":
			http.Redirect(w, r, "/never", http.StatusTemporaryRedirect)
		default:
			t.Errorf("credentialed event delivery followed redirect to %s", r.URL.Path)
		}
	}))
	defer server.Close()

	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	headers := filepath.Join(dir, "headers.json")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(headers, []byte(`{"Authorization":"Bearer private-events"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/events", "/redirect"} {
		backend, err := OpenHTTPBatchBackend(server.URL+path, headers, ca)
		if err != nil {
			t.Fatal(err)
		}
		err = backend.Write(t.Context(), []RuntimeEvent{{Type: EventSandboxCreated, SandboxID: "example"}})
		_ = backend.Close()
		if path == "/events" && err != nil || path == "/redirect" && (err == nil || err.Error() != "HTTP status 307") {
			t.Fatalf("unexpected delivery result for %s: %v", path, err)
		}
	}
	if delivered.Load() != 1 {
		t.Fatal("no authenticated event batch reached the destination")
	}
}

func TestHTTPBatchBackendStatusAndRedirect(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/private/error":
			var payload struct {
				Events []RuntimeEvent `json:"events"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.Events == nil || len(payload.Events) != 0 {
				t.Errorf("expected an empty events array, got %+v (%v)", payload, err)
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, strings.Repeat("private", 10000))
		case "/private/redirect":
			http.Redirect(w, r, "/target", http.StatusTemporaryRedirect)
		default:
			t.Errorf("followed redirect to %s", r.URL.Path)
		}
	}))
	defer server.Close()
	for path, status := range map[string]string{"/private/error": "503", "/private/redirect": "307"} {
		backend := NewHTTPBatchBackend(server.URL+path, nil, nil)
		err := backend.Write(t.Context(), nil)
		if err == nil || !strings.Contains(err.Error(), status) || strings.Contains(err.Error(), "private") {
			t.Errorf("%s: want status %s without endpoint or body, got %v", path, status, err)
		}
	}
	if requests.Load() != 2 {
		t.Errorf("got %d requests, want two without retries or redirects", requests.Load())
	}
}
