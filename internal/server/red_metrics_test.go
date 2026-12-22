package server

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

const controllerREDMetrics = "/v1/diagnostics/red/metrics"

func TestControllerREDAdmissionAndRequestFraming(t *testing.T) {
	f, _ := autoPauseHTTPFixture(t, false)
	probe := installDiagnosticProbe(t, f, "node-a")
	probe.entered = make(chan struct{}, diagnosticConcurrency)
	probe.hold = make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan struct{}, diagnosticConcurrency)
	for range diagnosticConcurrency {
		go func() {
			defer func() { finished <- struct{}{} }()
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/v1/diagnostics/nodes/node-a", nil)
			r.Header.Set("X-API-KEY", f.key)
			f.app.ServeHTTP(httptest.NewRecorder(), r)
		}()
		select {
		case <-probe.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("node diagnostic did not acquire a shared slot")
		}
	}
	busy, _ := diagnosticHTTP(t, f, controllerREDMetrics, f.key, http.StatusServiceUnavailable)
	if !bytes.Contains(busy, []byte(`"message":"diagnostics busy"`)) {
		t.Fatalf("expected admission refusal, got %s", busy)
	}

	for _, framing := range []struct{ name, request string }{
		{"content_length", "Content-Length: 1\r\n\r\n"},
		{"partial_chunk", "Transfer-Encoding: chunked\r\n\r\n2\r\nx"},
		{"empty_chunked", "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
	} {
		t.Run(framing.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", f.server.Listener.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			// Even at capacity, an unfinished or chunked body is rejected before admission.
			request := "GET " + controllerREDMetrics + " HTTP/1.1\r\nHost: controller.test\r\nX-API-KEY: " + f.key + "\r\n" + framing.request
			if _, err := io.WriteString(conn, request); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatalf("withheld request body prevented a prompt response: %v", err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusBadRequest || !resp.Close || resp.Header.Get("Cache-Control") != "no-store" || !bytes.Contains(body, []byte(`"message":"invalid diagnostic query"`)) {
				t.Fatalf("invalid scrape was not safely refused: status=%d close=%v body=%q err=%v", resp.StatusCode, resp.Close, body, err)
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatalf("body-bearing connection did not close: %v", err)
			}
		})
	}

	cancel()
	for range diagnosticConcurrency {
		select {
		case <-finished:
		case <-time.After(2 * time.Second):
			t.Fatal("canceled diagnostic did not finish")
		}
	}
	body, headers := diagnosticHTTP(t, f, controllerREDMetrics, f.key, http.StatusOK)
	if headers.Get("Content-Length") != strconv.Itoa(len(body)) || !bytes.HasPrefix(body, []byte("# HELP sandbox_operation_duration_seconds ")) {
		t.Fatal("recovered scrape was incomplete or incorrectly framed")
	}
}

// Serve one connection without OS socket buffers, so a client that does not
// read blocks a real net/http write regardless of scrape size.
type redPipeListener struct {
	net.Listener
	pipe net.Conn
}

func (l *redPipeListener) Accept() (net.Conn, error) {
	if l.pipe == nil {
		return l.Listener.Accept()
	}
	conn := l.pipe
	l.pipe = nil
	return conn, nil
}

type redPipeConn struct {
	net.Conn
	started  chan bool
	finished chan error
}

func (c *redPipeConn) Write(p []byte) (int, error) {
	select {
	case c.started <- bytes.HasPrefix(p, []byte("HTTP/1.1 200 OK\r\n")):
	default:
	}
	n, err := c.Conn.Write(p)
	select {
	case c.finished <- err:
	default:
	}
	return n, err
}

func TestControllerREDSlowReaderReleasesSlotAndAbortsWrite(t *testing.T) {
	f, _ := autoPauseHTTPFixture(t, false)
	// Only one slot is available to the slow scrape and then its sibling.
	for range diagnosticConcurrency - 1 {
		f.app.diagnosticSlots <- struct{}{}
	}
	defer func() {
		for range diagnosticConcurrency - 1 {
			<-f.app.diagnosticSlots
		}
	}()

	client, peer := net.Pipe()
	conn := &redPipeConn{Conn: peer, started: make(chan bool, 1), finished: make(chan error, 1)}
	const budget = 2 * time.Second
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), budget)
		defer cancel()
		f.app.ServeHTTP(w, r.WithContext(ctx))
	}))
	srv.Listener = &redPipeListener{Listener: srv.Listener, pipe: conn}
	srv.Start()
	defer srv.Close()
	defer client.Close()
	if err := client.SetWriteDeadline(time.Now().Add(budget)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(client, "GET "+controllerREDMetrics+" HTTP/1.1\r\nHost: controller.test\r\nX-API-KEY: "+f.key+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case ok := <-conn.started:
		if !ok {
			t.Fatal("slow client did not reach a successful scrape response")
		}
	case <-time.After(budget):
		t.Fatal("slow scrape did not reach the transport write")
	}
	// The blocked consumer cannot prevent another scrape from completing.
	diagnosticHTTP(t, f, controllerREDMetrics, f.key, http.StatusOK)
	select {
	case err := <-conn.finished:
		t.Fatalf("slow write completed before the sibling scrape: %v", err)
	default:
	}
	select {
	case err := <-conn.finished:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("slow write was not bounded by the scrape deadline: %v", err)
		}
	case <-time.After(budget + time.Second):
		t.Fatal("the inherited deadline did not terminate the slow write")
	}
}

func TestControllerREDRecorderResponse(t *testing.T) {
	f, _ := autoPauseHTTPFixture(t, false)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		r := httptest.NewRequest(method, controllerREDMetrics, nil)
		r.Header.Set("X-API-KEY", f.key)
		w := httptest.NewRecorder()
		f.app.ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
			t.Fatalf("unexpected %s recorder response: status=%d headers=%v", method, w.Code, w.Header())
		}
		size, err := strconv.Atoi(w.Header().Get("Content-Length"))
		if err != nil || size <= 0 || (method == http.MethodGet && size != w.Body.Len()) || (method == http.MethodHead && w.Body.Len() != 0) {
			t.Fatalf("unexpected %s framing: declared=%d written=%d err=%v", method, size, w.Body.Len(), err)
		}
	}
}
