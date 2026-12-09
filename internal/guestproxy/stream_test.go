package guestproxy_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type streamUnwrapWriter struct{ http.ResponseWriter }

func (w streamUnwrapWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func streamWait(t *testing.T, done <-chan struct{}, description string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal(description)
	}
}

func streamContext(t *testing.T, contexts <-chan context.Context) context.Context {
	t.Helper()
	select {
	case ctx := <-contexts:
		return ctx
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not expose its bound context")
		return nil
	}
}

func TestBoundStreamHTTP1RevocationSettlesOriginalHeldUpload(t *testing.T) {
	for _, framing := range []string{"Content-Length: 64\r\n", "Transfer-Encoding: chunked\r\n"} {
		for _, unwrap := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/unwrap=%v", strings.TrimSpace(framing), unwrap), func(t *testing.T) {
				contexts := make(chan context.Context, 1)
				done := make(chan struct{})
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					defer close(done)
					if unwrap {
						w = streamUnwrapWriter{w}
					}
					r, finish := guestproxy.BindStreamIO(w, r)
					defer finish()
					contexts <- r.Context()
					_, _ = io.WriteString(w, "first\n")
					_ = http.NewResponseController(w).Flush()
					_, _ = io.Copy(io.Discard, r.Body)
				}))
				defer server.Close()
				conn, err := net.Dial("tcp", server.Listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := fmt.Fprintf(conn, "POST /files HTTP/1.1\r\nHost: test\r\n%s\r\n", framing); err != nil {
					t.Fatal(err)
				}
				response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
				if err != nil {
					t.Fatal("full duplex failed to expose the response before upload completion", err)
				}
				defer response.Body.Close()
				first := make([]byte, len("first\n"))
				if _, err := io.ReadFull(response.Body, first); err != nil || string(first) != "first\n" {
					t.Fatalf("initial response = %q, %v", first, err)
				}
				ctx := streamContext(t, contexts)
				guestproxy.RevokeStreamIO(ctx)
				remaining, err := io.ReadAll(response.Body)
				if err == nil || len(remaining) != 0 {
					t.Fatalf("revocation invented a final response: tail=%q error=%v", remaining, err)
				}
				streamWait(t, done, "revoked handler retained its original withheld input")
				// Late revocation must not reuse a returned native writer.
				guestproxy.RevokeStreamIO(ctx)
			})
		}
	}
}

func TestBoundStreamHTTP2RevocationLeavesSameConnectionSiblingAlive(t *testing.T) {
	contexts := make(chan context.Context, 1)
	revokedDone := make(chan struct{})
	releaseSibling := make(chan struct{})
	var releaseOnce sync.Once
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, finish := guestproxy.BindStreamIO(w, r)
		if r.URL.Path == "/revoke" {
			defer close(revokedDone)
		}
		defer finish()
		if r.URL.Path == "/revoke" {
			contexts <- r.Context()
			_, _ = io.WriteString(w, "authorized\n")
			_ = http.NewResponseController(w).Flush()
			_, _ = io.Copy(io.Discard, r.Body)
			return
		}
		_, _ = io.WriteString(w, "sibling-start\n")
		_ = http.NewResponseController(w).Flush()
		<-releaseSibling
		_, _ = io.WriteString(w, "sibling-finish\n")
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	defer releaseOnce.Do(func() { close(releaseSibling) })
	client := server.Client()
	client.Timeout = 5 * time.Second
	body, upload := io.Pipe()
	defer upload.Close()
	defer body.Close()
	var firstConn, siblingConn net.Conn
	request, err := http.NewRequest(http.MethodPost, server.URL+"/revoke", body)
	if err != nil {
		t.Fatal(err)
	}
	request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { firstConn = info.Conn }}))
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.ProtoMajor != 2 {
		t.Fatal("test did not negotiate actual HTTP/2")
	}
	first := make([]byte, len("authorized\n"))
	if _, err := io.ReadFull(response.Body, first); err != nil {
		t.Fatal(err)
	}
	siblingRequest, err := http.NewRequest(http.MethodGet, server.URL+"/sibling", nil)
	if err != nil {
		t.Fatal(err)
	}
	siblingRequest = siblingRequest.WithContext(httptrace.WithClientTrace(siblingRequest.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { siblingConn = info.Conn }}))
	sibling, err := client.Do(siblingRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer sibling.Body.Close()
	if sibling.ProtoMajor != 2 || firstConn == nil || siblingConn != firstConn {
		t.Fatal("sibling did not use the revoked stream's HTTP/2 connection")
	}
	prefix := make([]byte, len("sibling-start\n"))
	if _, err := io.ReadFull(sibling.Body, prefix); err != nil {
		t.Fatal(err)
	}
	guestproxy.RevokeStreamIO(streamContext(t, contexts))
	if tail, err := io.ReadAll(response.Body); err == nil || len(tail) != 0 {
		t.Fatalf("revoked HTTP/2 response was not reset: tail=%q error=%v", tail, err)
	}
	streamWait(t, revokedDone, "HTTP/2 revoked input did not settle")
	releaseOnce.Do(func() { close(releaseSibling) })
	tail, err := io.ReadAll(sibling.Body)
	if err != nil || string(prefix)+string(tail) != "sibling-start\nsibling-finish\n" {
		t.Fatalf("revocation damaged sibling stream: prefix=%q tail=%q error=%v", prefix, tail, err)
	}
}

func TestBoundStreamDirectRevocationInterruptsBlockedOriginalWrite(t *testing.T) {
	contexts := make(chan context.Context, 1)
	writing := make(chan struct{})
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		r, finish := guestproxy.BindStreamIO(w, r)
		defer finish()
		contexts <- r.Context()
		close(writing)
		// A peer that never reads cannot absorb this write in socket buffers.
		_, _ = w.Write(bytes.Repeat([]byte("x"), 64<<20))
	}))
	defer server.Close()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if tcp, ok := conn.(*net.TCPConn); ok {
		if err := tcp.SetReadBuffer(1024); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	ctx := streamContext(t, contexts)
	streamWait(t, writing, "handler did not start its original write")
	select {
	case <-done:
		t.Fatal("test did not hold the original downstream write")
	case <-time.After(100 * time.Millisecond):
	}
	guestproxy.RevokeStreamIO(ctx)
	streamWait(t, done, "direct scoped revocation did not interrupt blocked downstream output")
}

func TestBoundStreamNormalFinishPreservesHTTP1KeepAlive(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, finish := guestproxy.BindStreamIO(w, r)
		defer finish()
		_, _ = io.Copy(io.Discard, r.Body)
		guestproxy.PrepareStreamResponse(r.Context(), w, nil)
		calls.Add(1)
		_, _ = io.WriteString(w, "complete\n")
	}))
	defer server.Close()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(conn)
	for _, input := range []string{"Content-Length: 4\r\n\r\ndone", "Transfer-Encoding: chunked\r\n\r\n4\r\ndone\r\n0\r\n\r\n"} {
		if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: test\r\n"+input); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || string(body) != "complete\n" || response.Close {
			t.Fatalf("normal finish damaged framing/reuse: body=%q close=%v error=%v", body, response.Close, err)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("normal completion lost a keepalive request")
	}
}

func TestBoundStreamCallerCancellationSettlesHeldInput(t *testing.T) {
	entered := make(chan struct{})
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		r, finish := guestproxy.BindStreamIO(w, r)
		defer finish()
		close(entered)
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	defer server.Close()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 64\r\n\r\n"); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	streamWait(t, entered, "handler did not enter held upload")
	_ = conn.Close()
	streamWait(t, done, "caller cancellation retained original HTTP input")
}

// This writer exercises the public native-control seam, not helper internals.
// It deliberately holds a callback so finish must join it before returning.
type joiningStreamWriter struct {
	*httptest.ResponseRecorder
	entered  chan struct{}
	release  chan struct{}
	once     sync.Once
	returned atomic.Bool
	late     atomic.Bool
}

func (w *joiningStreamWriter) SetReadDeadline(time.Time) error {
	if w.returned.Load() {
		w.late.Store(true)
	}
	w.once.Do(func() { close(w.entered) })
	<-w.release
	return nil
}

func (w *joiningStreamWriter) SetWriteDeadline(time.Time) error {
	if w.returned.Load() {
		w.late.Store(true)
	}
	return nil
}

func TestBoundStreamFinishJoinsRevocationAndIsIdempotent(t *testing.T) {
	writer := &joiningStreamWriter{ResponseRecorder: httptest.NewRecorder(), entered: make(chan struct{}), release: make(chan struct{})}
	r, finish := guestproxy.BindStreamIO(writer, httptest.NewRequest(http.MethodGet, "/", nil))
	revoked := make(chan struct{})
	go func() { guestproxy.RevokeStreamIO(r.Context()); close(revoked) }()
	streamWait(t, writer.entered, "revocation did not enter native control")
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		defer func() {
			if value := recover(); value != http.ErrAbortHandler {
				t.Errorf("revoked finish panic = %v", value)
			}
			writer.returned.Store(true)
		}()
		finish()
	}()
	select {
	case <-finished:
		t.Fatal("finish returned while original native control was active")
	case <-time.After(20 * time.Millisecond):
	}
	close(writer.release)
	streamWait(t, revoked, "revocation did not return after native control")
	streamWait(t, finished, "finish did not join native control")
	finish()
	guestproxy.RevokeStreamIO(r.Context())
	if writer.late.Load() {
		t.Fatal("native writer control was used after finish")
	}
}

type opaqueStreamWriter struct{ http.ResponseWriter }

func TestBoundStreamMissingNativeFullDuplexDoesNotPretendToBindHeldInput(t *testing.T) {
	writer := opaqueStreamWriter{httptest.NewRecorder()}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("input"))
	defer func() {
		if value := recover(); value != http.ErrAbortHandler {
			t.Fatalf("opaque original control must fail closed, got %v", value)
		}
	}()
	_, finish := guestproxy.BindStreamIO(writer, request)
	finish()
}

func TestBoundStreamOrdinaryBodyCloseDoesNotRevokeResponse(t *testing.T) {
	writer := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("input"))
	request.ProtoMajor = 2
	bound, finish := guestproxy.BindStreamIO(writer, request)
	defer finish()
	if err := bound.Body.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-bound.Context().Done():
		t.Fatal("ordinary outbound body close was treated as authorization revocation")
	default:
	}
	_, _ = io.WriteString(writer, "valid delayed response\n")
	finish()
	if writer.Body.String() != "valid delayed response\n" {
		t.Fatal("ordinary body close truncated the valid response")
	}
}

type flushingStreamWriter struct {
	*httptest.ResponseRecorder
	flushing    chan struct{}
	interrupted chan struct{}
	once        sync.Once
}

func (w *flushingStreamWriter) FlushError() error {
	close(w.flushing)
	<-w.interrupted
	return context.DeadlineExceeded
}

func (*flushingStreamWriter) SetReadDeadline(time.Time) error { return nil }

func (w *flushingStreamWriter) SetWriteDeadline(time.Time) error {
	w.once.Do(func() { close(w.interrupted) })
	return nil
}

func TestBoundStreamRevocationRemainsLiveDuringFinishFlush(t *testing.T) {
	writer := &flushingStreamWriter{
		ResponseRecorder: httptest.NewRecorder(),
		flushing:         make(chan struct{}), interrupted: make(chan struct{}),
	}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("held"))
	request.ProtoMajor = 2
	bound, finish := guestproxy.BindStreamIO(writer, request)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if value := recover(); value != http.ErrAbortHandler {
				t.Errorf("interrupted finish panic = %v", value)
			}
		}()
		finish()
	}()
	streamWait(t, writer.flushing, "finish did not enter the original response flush")
	guestproxy.RevokeStreamIO(bound.Context())
	streamWait(t, done, "finish disabled revocation before its blocked flush completed")
}

func TestBoundStreamOpaqueOutputOnlyCancelsContextWithoutInventingControl(t *testing.T) {
	writer := opaqueStreamWriter{httptest.NewRecorder()}
	bound, finish := guestproxy.BindStreamIO(writer, httptest.NewRequest(http.MethodGet, "/", nil))
	guestproxy.RevokeStreamIO(bound.Context())
	select {
	case <-bound.Context().Done():
	default:
		t.Fatal("missing native output control prevented transport cancellation")
	}
	defer func() {
		if value := recover(); value != http.ErrAbortHandler {
			t.Fatalf("unsupported output must use handler-owned abort, got %v", value)
		}
	}()
	finish()
}

type originalStreamBody struct {
	io.Reader
	closes atomic.Int32
}

func (b *originalStreamBody) Close() error {
	b.closes.Add(1)
	return nil
}

func TestBoundStreamFinishRetainsOriginalInputAcrossProxyRewrite(t *testing.T) {
	original := &originalStreamBody{Reader: strings.NewReader("input")}
	request := httptest.NewRequest(http.MethodPost, "/", original)
	request.ProtoMajor = 2
	writer := httptest.NewRecorder()
	bound, finish := guestproxy.BindStreamIO(writer, request)
	if err := bound.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if original.closes.Load() != 0 {
		t.Fatal("transport completion took ownership of original input")
	}
	bound.Body = http.NoBody
	_, _ = io.WriteString(writer, "rewritten response\n")
	finish()
	finish()
	if original.closes.Load() != 1 || writer.Body.String() != "rewritten response\n" {
		t.Fatal("finish lost or settled the original input more than once")
	}
}

func TestBoundStreamNormalHeldHTTP1InputPreservesCompleteResponseAndNeverReusesFraming(t *testing.T) {
	for _, uploadFraming := range []string{"Content-Length: 64\r\n", "Transfer-Encoding: chunked\r\n"} {
		for _, fixedResponse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fixed-response=%v", strings.TrimSpace(uploadFraming), fixedResponse), func(t *testing.T) {
				const first = "response-first\n"
				const last = "response-complete\n"
				release := make(chan struct{})
				var releaseOnce sync.Once
				var calls atomic.Int32
				done := make(chan struct{})
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					defer close(done)
					r, finish := guestproxy.BindStreamIO(w, r)
					defer finish()
					guestproxy.PrepareStreamResponse(r.Context(), w, nil)
					if fixedResponse {
						w.Header().Set("Content-Length", fmt.Sprint(len(first)+len(last)))
					}
					_, _ = io.WriteString(w, first)
					_ = http.NewResponseController(w).Flush()
					<-release
					_, _ = io.WriteString(w, last)
				}))
				defer server.Close()
				defer releaseOnce.Do(func() { close(release) })
				conn, err := net.Dial("tcp", server.Listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := fmt.Fprintf(conn, "POST /files HTTP/1.1\r\nHost: test\r\n%s\r\n", uploadFraming); err != nil {
					t.Fatal(err)
				}
				reader := bufio.NewReader(conn)
				response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				prefix := make([]byte, len(first))
				if _, err := io.ReadFull(response.Body, prefix); err != nil || string(prefix) != first {
					t.Fatalf("early output blocked on withheld input: prefix=%q error=%v", prefix, err)
				}
				// These bytes belong to the unfinished first upload, not a
				// new request. They must never become a second dispatch.
				if _, err := io.WriteString(conn, "GET /must-not-run HTTP/1.1\r\nHost: test\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				releaseOnce.Do(func() { close(release) })
				tail, err := io.ReadAll(response.Body)
				if err != nil || string(prefix)+string(tail) != first+last || !response.Close {
					t.Fatalf("normal finish lost response framing: tail=%q close=%v error=%v", tail, response.Close, err)
				}
				// A reset is also terminal after the complete response framing
				// was validated above: unread upload bytes can provoke TCP RST.
				// A timeout, extra byte, or any other error still fails.
				if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
					t.Fatal("incomplete HTTP/1 input survived response completion", err)
				}
				streamWait(t, done, "normal finish retained withheld original input")
				if calls.Load() != 1 {
					t.Fatal("unread original input was parsed as a new request")
				}
			})
		}
	}
}

type blockedOriginalStreamBody struct {
	started     chan struct{}
	release     chan struct{}
	startOnce   sync.Once
	releaseOnce sync.Once
	closes      atomic.Int32
}

func (b *blockedOriginalStreamBody) Read(p []byte) (int, error) {
	b.startOnce.Do(func() { close(b.started) })
	<-b.release
	return copy(p, "late"), io.EOF
}

func (b *blockedOriginalStreamBody) unblock() {
	b.releaseOnce.Do(func() { close(b.release) })
}

func (b *blockedOriginalStreamBody) Close() error {
	b.closes.Add(1)
	b.unblock()
	return nil
}

type streamCloseSuppressor struct{ io.ReadCloser }

func (streamCloseSuppressor) Close() error { return nil }

func TestPreparedStreamRequestCloseStopsBorrowedReadWithoutCancelingResponse(t *testing.T) {
	original := &blockedOriginalStreamBody{started: make(chan struct{}), release: make(chan struct{})}
	request := httptest.NewRequest(http.MethodPost, "/", original)
	request.ProtoMajor = 2
	writer := httptest.NewRecorder()
	bound, finish := guestproxy.BindStreamIO(writer, request)
	defer finish()
	defer original.unblock()
	// Preserve the close-suppressing body chain that Rewrite receives.
	bound.Body = streamCloseSuppressor{bound.Body}
	guestproxy.PrepareStreamRequest(bound)
	p := make([]byte, 4)
	type readResult struct {
		n   int
		err error
	}
	result := make(chan readResult, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		n, err := bound.Body.Read(p)
		result <- readResult{n: n, err: err}
	}()
	streamWait(t, original.started, "borrowed Read did not demand original input")
	if err := bound.Body.Close(); err != nil {
		t.Fatal(err)
	}
	streamWait(t, done, "transport Close waited for withheld original input")
	read := <-result
	if read.n != 0 || read.err == nil || errors.Is(read.err, io.EOF) {
		t.Fatalf("stopped borrowed Read fabricated completion: n=%d error=%v", read.n, read.err)
	}
	if bound.Context().Err() != nil || original.closes.Load() != 0 {
		t.Fatal("ordinary transport Close canceled context or closed original input")
	}
	copy(p, "used")
	_, _ = io.WriteString(writer, "valid delayed response\n")
	finish()
	if string(p) != "used" {
		t.Fatalf("original Read retained caller-owned slice after borrowed Read returned: %q", p)
	}
	if original.closes.Load() != 1 || writer.Body.String() != "valid delayed response\n" {
		t.Fatal("normal finish lost response or original-input ownership")
	}
}

type demandOnlyStreamBody struct {
	calls       atomic.Int32
	second      chan struct{}
	release     chan struct{}
	secondOnce  sync.Once
	releaseOnce sync.Once
}

func (b *demandOnlyStreamBody) Read(p []byte) (int, error) {
	if b.calls.Add(1) == 1 {
		return copy(p, "one"), nil
	}
	b.secondOnce.Do(func() { close(b.second) })
	<-b.release
	return 0, io.EOF
}

func (b *demandOnlyStreamBody) Close() error {
	b.releaseOnce.Do(func() { close(b.release) })
	return nil
}

func TestBoundStreamOriginalReaderRunsOnlyOnDemand(t *testing.T) {
	original := &demandOnlyStreamBody{second: make(chan struct{}), release: make(chan struct{})}
	request := httptest.NewRequest(http.MethodPost, "/", original)
	request.ProtoMajor = 2
	bound, finish := guestproxy.BindStreamIO(httptest.NewRecorder(), request)
	defer finish()
	p := make([]byte, 3)
	if n, err := bound.Body.Read(p); n != 3 || err != nil || string(p) != "one" {
		t.Fatalf("first demanded Read = %d, %q, %v", n, p, err)
	}
	select {
	case <-original.second:
		t.Fatal("original input was prefetched without a second borrowed Read")
	case <-time.After(20 * time.Millisecond):
	}
	if original.calls.Load() != 1 {
		t.Fatal("more than one original Read ran for one demand")
	}
}

type responseControlStreamWriter struct {
	*httptest.ResponseRecorder
	flushes        atomic.Int32
	readDeadlines  atomic.Int32
	writeDeadlines atomic.Int32
}

func (w *responseControlStreamWriter) FlushError() error {
	w.flushes.Add(1)
	w.ResponseRecorder.Flush()
	return nil
}

func (w *responseControlStreamWriter) SetReadDeadline(time.Time) error {
	w.readDeadlines.Add(1)
	return nil
}

func (w *responseControlStreamWriter) SetWriteDeadline(time.Time) error {
	w.writeDeadlines.Add(1)
	return nil
}

func TestPreparedEmptyResponseEOFAndCloseDoNotControlWriterOrOriginalInput(t *testing.T) {
	original := &blockedOriginalStreamBody{started: make(chan struct{}), release: make(chan struct{})}
	request := httptest.NewRequest(http.MethodPost, "/", original)
	request.ProtoMajor = 2
	writer := &responseControlStreamWriter{ResponseRecorder: httptest.NewRecorder()}
	bound, finish := guestproxy.BindStreamIO(writer, request)
	defer finish()
	defer original.unblock()
	borrowedDone := make(chan struct{})
	var borrowedErr error
	go func() {
		defer close(borrowedDone)
		_, borrowedErr = bound.Body.Read(make([]byte, 4))
	}()
	streamWait(t, original.started, "original read did not start")
	response := &http.Response{StatusCode: 204, Header: make(http.Header), Body: http.NoBody}
	guestproxy.PrepareStreamResponse(bound.Context(), writer, response)
	writer.WriteHeader(response.StatusCode)
	if n, err := response.Body.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("empty response Read = %d, %v", n, err)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	streamWait(t, borrowedDone, "response EOF/Close retained the borrowed transport read")
	if borrowedErr == nil || errors.Is(borrowedErr, io.EOF) {
		t.Fatalf("stopped borrowed read fabricated EOF: %v", borrowedErr)
	}
	if writer.flushes.Load() != 0 || writer.readDeadlines.Load() != 0 || writer.writeDeadlines.Load() != 0 {
		t.Fatal("response body EOF/Close touched writer controls while proxy flusher could still own them")
	}
	if original.closes.Load() != 0 || bound.Context().Err() != nil {
		t.Fatal("response EOF/Close prematurely settled original input or canceled response context")
	}
	// Handler completion, after the proxy flusher has stopped, owns these.
	finish()
	if writer.flushes.Load() != 1 || original.closes.Load() != 1 || writer.Code != 204 || writer.Body.Len() != 0 {
		t.Fatal("finish did not flush the empty response and retire original input exactly once")
	}
}

type countedOriginalStreamReader struct {
	io.Reader
	reads atomic.Int32
}

func (r *countedOriginalStreamReader) Read(p []byte) (int, error) {
	r.reads.Add(1)
	return r.Reader.Read(p)
}

func TestBoundStreamOneByteProbeDoesNotPinSubsequentBulkReads(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), (64<<10)/16)
	original := &countedOriginalStreamReader{Reader: bytes.NewReader(payload)}
	request := httptest.NewRequest(http.MethodGet, "/", io.NopCloser(original))
	request.ProtoMajor = 2
	request.ContentLength = -1
	bound, finish := guestproxy.BindStreamIO(httptest.NewRecorder(), request)
	defer finish()
	var received bytes.Buffer
	probe := make([]byte, 1)
	n, err := bound.Body.Read(probe)
	if err != nil {
		t.Fatal(err)
	}
	received.Write(probe[:n])
	// Match a transport's one-byte unknown-length GET probe followed by a
	// bulk upload demand. The writer-only view keeps CopyBuffer's demand
	// explicit rather than selecting bytes.Buffer.ReadFrom's own sizing.
	_, err = io.CopyBuffer(struct{ io.Writer }{&received}, bound.Body, make([]byte, 64<<10))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(received.Bytes(), payload) {
		t.Fatal("probe followed by bulk demand lost or reordered original input")
	}
	// This is an I/O-work bound, not a required individual Read length.
	// The original bytes.Reader can serve a demanded chunk immediately;
	// allow multiple chunks and EOF, but not one exchange per payload byte.
	if reads := original.reads.Load(); reads > 8 {
		t.Fatalf("one-byte probe pinned bulk input to tiny original reads: %d reads for %d bytes", reads, len(payload))
	}
}

func TestAfterStreamIOBareContextDoesNotRunCompletion(t *testing.T) {
	called := false
	if guestproxy.AfterStreamIO(context.Background(), func() { called = true }) {
		t.Fatal("bare context reported a handler I/O scope")
	}
	if called {
		t.Fatal("bare context ran a completion without a handler I/O scope")
	}
}

func TestAfterStreamIONoBodyFinishAndLateCompletionAllowScopeReentry(t *testing.T) {
	writer := &responseControlStreamWriter{ResponseRecorder: httptest.NewRecorder()}
	bound, finish := guestproxy.BindStreamIO(writer, httptest.NewRequest(http.MethodGet, "/", nil))
	var completed atomic.Int32
	if !guestproxy.AfterStreamIO(bound.Context(), func() {
		if writer.flushes.Load() != 1 {
			t.Error("completion ran before final output flush")
		}
		completed.Add(1)
		guestproxy.RevokeStreamIO(bound.Context())
		if !guestproxy.AfterStreamIO(bound.Context(), func() { completed.Add(1) }) {
			t.Error("completion lost its finished scope during reentry")
		}
	}) {
		t.Fatal("bound no-body handler did not retain completion")
	}
	if !guestproxy.AfterStreamIO(bound.Context(), func() { completed.Add(1) }) {
		t.Fatal("bound no-body handler did not retain second completion")
	}
	if completed.Load() != 0 {
		t.Fatal("active scope ran completion before finish")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		finish()
	}()
	streamWait(t, done, "completion deadlocked reentering the finished scope")
	if completed.Load() != 3 || writer.readDeadlines.Load() != 0 || writer.writeDeadlines.Load() != 0 {
		t.Fatal("finish repeated/lost completion or left native controls active during callbacks")
	}
	lateDone := make(chan struct{})
	go func() {
		defer close(lateDone)
		if !guestproxy.AfterStreamIO(bound.Context(), func() {
			completed.Add(1)
			guestproxy.RevokeStreamIO(bound.Context())
			if !guestproxy.AfterStreamIO(bound.Context(), func() { completed.Add(1) }) {
				t.Error("late completion lost its scope during reentry")
			}
		}) {
			t.Error("finished bound scope rejected late completion")
		}
		if completed.Load() != 5 {
			t.Error("late completion did not run inline before registration returned")
		}
	}()
	streamWait(t, lateDone, "late completion ran under the scope mutex")
	finish()
	if completed.Load() != 5 || writer.flushes.Load() != 1 {
		t.Fatal("idempotent finish repeated callbacks or output flush")
	}
}

type completingOriginalStreamBody struct {
	*blockedOriginalStreamBody
	returned chan struct{}
}

func (b *completingOriginalStreamBody) Read(p []byte) (int, error) {
	defer close(b.returned)
	return b.blockedOriginalStreamBody.Read(p)
}

type failingCompletionFlushWriter struct{ *responseControlStreamWriter }

func (w failingCompletionFlushWriter) FlushError() error {
	w.flushes.Add(1)
	return io.ErrClosedPipe
}

func TestAfterStreamIOPanicRunsCompletionsAfterOriginalReadRetirement(t *testing.T) {
	original := &completingOriginalStreamBody{
		blockedOriginalStreamBody: &blockedOriginalStreamBody{started: make(chan struct{}), release: make(chan struct{})},
		returned:                  make(chan struct{}),
	}
	request := httptest.NewRequest(http.MethodPost, "/", original)
	request.ProtoMajor = 2
	writer := failingCompletionFlushWriter{&responseControlStreamWriter{ResponseRecorder: httptest.NewRecorder()}}
	bound, finish := guestproxy.BindStreamIO(writer, request)
	defer original.unblock()
	borrowedDone := make(chan struct{})
	go func() {
		defer close(borrowedDone)
		_, _ = bound.Body.Read(make([]byte, 4))
	}()
	streamWait(t, original.started, "original reader did not start")
	var completed atomic.Int32
	if !guestproxy.AfterStreamIO(bound.Context(), func() {
		if original.closes.Load() != 1 {
			t.Error("panic completion preceded original input Close")
		}
		select {
		case <-original.returned:
		default:
			t.Error("panic completion preceded original reader retirement")
		}
		guestproxy.RevokeStreamIO(bound.Context())
		completed.Add(1)
	}) {
		t.Fatal("bound input handler did not retain completion")
	}
	guestproxy.AfterStreamIO(bound.Context(), func() { completed.Add(1) })
	response := &http.Response{StatusCode: 204, Header: make(http.Header), Body: http.NoBody}
	guestproxy.PrepareStreamResponse(bound.Context(), writer, response)
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	streamWait(t, borrowedDone, "response Close did not release borrowed input")
	if completed.Load() != 0 || original.closes.Load() != 0 {
		t.Fatal("response Close completed handler ownership before finish")
	}
	panicResult := make(chan any, 1)
	go func() {
		defer func() { panicResult <- recover() }()
		finish()
	}()
	select {
	case value := <-panicResult:
		if value != http.ErrAbortHandler {
			t.Fatalf("failed final flush panic = %v", value)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("panic cleanup failed to retire input or reenter completion scope")
	}
	if completed.Load() != 2 || writer.flushes.Load() != 1 || writer.readDeadlines.Load() != 1 || writer.writeDeadlines.Load() != 1 {
		t.Fatal("panic cleanup lost completion or used native controls after marking scope finished")
	}
	if !guestproxy.AfterStreamIO(bound.Context(), func() { completed.Add(1) }) || completed.Load() != 3 {
		t.Fatal("aborted finished scope did not invoke late completion inline")
	}
}
