package datagateway

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

type benchmarkTransport struct{}

func (benchmarkTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}, nil
}

// Keep recorder snapshots, body buffering and socket I/O out of the measurement.
type benchmarkWriter struct {
	header http.Header
	status int
}

func (w *benchmarkWriter) Header() http.Header       { return w.header }
func (w *benchmarkWriter) WriteHeader(status int)    { w.status = status }
func (*benchmarkWriter) Write(p []byte) (int, error) { return len(p), nil }
func (*benchmarkWriter) Flush()                      {}
func (*benchmarkWriter) EnableFullDuplex() error     { return nil }

func BenchmarkDataGatewayProxy(b *testing.B) {
	origin := &forwardingOrigin{
		target:    url.URL{Scheme: "http", Host: "guest.example"},
		transport: benchmarkTransport{},
	}
	h := NewHandler(func(string) (DataTarget, error) { return origin, nil })
	r := httptest.NewRequest(http.MethodGet, "https://gateway.example/files?path=/tmp/data", nil)
	r.Header.Set("E2b-Sandbox-Id", "sbx-benchmark")
	r.Header.Set("E2b-Sandbox-Port", "49983")
	r.Header.Set("X-Access-Token", "benchmark-access-token")
	r.Header.Set("X-API-KEY", "private")
	w := &benchmarkWriter{header: make(http.Header)}
	b.ReportAllocs()
	for b.Loop() {
		w.status = 0
		h.ServeHTTP(w, r)
		if w.status != http.StatusOK {
			b.Fatalf("gateway returned %d", w.status)
		}
	}
}
