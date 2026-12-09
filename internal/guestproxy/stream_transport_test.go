package guestproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func streamTransportWait(t *testing.T, done <-chan struct{}, description string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal(description)
	}
}

type streamTransportObservedInput struct {
	io.ReadCloser
	started chan<- struct{}
	once    sync.Once
}

func (b *streamTransportObservedInput) Read(p []byte) (int, error) {
	b.once.Do(func() { b.started <- struct{}{} })
	return b.ReadCloser.Read(p)
}

type streamTransportProxyError struct {
	err        error
	contextErr error
}

// Exercise the same original-input and response ownership as a ReverseProxy
// consumer. The transport is shared, installed once, and remains native TLS/H2.
func streamTransportProxy(t *testing.T, target string, dial func(context.Context, string, string) (net.Conn, error), trace *httptrace.ClientTrace) (*httptest.Server, <-chan struct{}, <-chan struct{}, <-chan streamTransportProxyError) {
	t.Helper()
	upstream, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{DialContext: StreamDialContext(dial)}
	t.Cleanup(transport.CloseIdleConnections)
	reads := make(chan struct{}, 16)
	done := make(chan struct{}, 16)
	failures := make(chan streamTransportProxyError, 16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { done <- struct{}{} }()
		if trace != nil {
			r = r.WithContext(httptrace.WithClientTrace(r.Context(), trace))
		}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = &streamTransportObservedInput{ReadCloser: r.Body, started: reads}
		}
		r, finish := BindStreamIO(w, r)
		defer finish()
		proxy := &httputil.ReverseProxy{
			Transport: transport,
			Rewrite: func(request *httputil.ProxyRequest) {
				request.SetURL(upstream)
				PrepareStreamRequest(request.Out)
			},
			ModifyResponse: func(response *http.Response) error {
				PrepareStreamResponse(r.Context(), w, response)
				return nil
			},
			ErrorHandler: func(w http.ResponseWriter, request *http.Request, err error) {
				failures <- streamTransportProxyError{err: err, contextErr: request.Context().Err()}
				PrepareStreamResponse(request.Context(), w, nil)
				w.WriteHeader(http.StatusBadGateway)
				_, _ = io.WriteString(w, "upstream failed\n")
			},
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server, reads, done, failures
}

func streamTransportListener(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

// The origin reads actual HTTP request headers, then waits until the original
// server-body Read has been entered with the caller withholding its upload.
func streamTransportOrigin(listener net.Listener, reads <-chan struct{}, response string) <-chan error {
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			done <- err
			return
		}
		request, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			done <- err
			return
		}
		if request.Method != http.MethodPost || request.URL.Path != "/files" {
			done <- fmt.Errorf("unexpected upstream request: %s %s", request.Method, request.URL)
			return
		}
		select {
		case <-reads:
		case <-time.After(5 * time.Second):
			done <- errors.New("original upload Read was not entered")
			return
		}
		if response != "" {
			_, err = io.WriteString(conn, response)
		}
		done <- err
	}()
	return done
}

func streamTransportOriginDone(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upstream fixture did not complete")
	}
}

func streamTransportHeldRequest(t *testing.T, server *httptest.Server, framing string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "POST /files HTTP/1.1\r\nHost: test\r\n%s\r\n", framing); err != nil {
		t.Fatal(err)
	}
	return conn, bufio.NewReader(conn)
}

func TestStreamTransportHTTP1PreResponseEOFSettlesOriginalHeldInput(t *testing.T) {
	for _, framing := range []string{"Content-Length: 64\r\n", "Transfer-Encoding: chunked\r\n"} {
		t.Run(strings.TrimSpace(framing), func(t *testing.T) {
			listener := streamTransportListener(t)
			server, reads, done, failures := streamTransportProxy(t, "http://"+listener.Addr().String(), nil, nil)
			originDone := streamTransportOrigin(listener, reads, "")
			_, reader := streamTransportHeldRequest(t, server, framing)
			response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
			if err != nil {
				t.Fatal("pre-response EOF retained the transport's original held Read", err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != http.StatusBadGateway || string(body) != "upstream failed\n" || !response.Close {
				t.Fatalf("failure response: status=%d body=%q close=%v error=%v", response.StatusCode, body, response.Close, err)
			}
			streamTransportWait(t, done, "pre-response EOF retained the proxy handler")
			streamTransportOriginDone(t, originDone)
			select {
			case failure := <-failures:
				if failure.err == nil || failure.contextErr != nil {
					t.Fatalf("physical EOF must fail RoundTrip without canceling its context: %+v", failure)
				}
			default:
				t.Fatal("physical EOF did not reach the actual proxy error handler")
			}
		})
	}
}

// This legal net.Conn result forces response bytes and EOF to be delivered in
// one Read, while the bytes themselves still come from an actual origin socket.
// It catches publishing terminal before net/http can trace those valid bytes.
type streamTransportFinalRead struct {
	net.Conn
	remaining int
}

func (c *streamTransportFinalRead) Read(p []byte) (int, error) {
	if c.remaining == 0 {
		return 0, io.EOF
	}
	if len(p) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := io.ReadFull(c.Conn, p)
	c.remaining -= n
	if c.remaining == 0 && n > 0 {
		err = io.EOF
	}
	return n, err
}

func TestStreamTransportHTTP1ValidEarlyResponseSurvivesHeldInput(t *testing.T) {
	responses := []struct {
		name   string
		wire   string
		status int
		body   string
	}{
		{"empty-200", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", 200, ""},
		{"empty-503", "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", 503, ""},
		{"fixed-503", "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: close\r\n\r\nbusy\n", 503, "busy\n"},
		{"chunked-503", "HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nbusy\n\r\n0\r\n\r\n", 503, "busy\n"},
	}
	for _, responseCase := range responses {
		for _, framing := range []string{"Content-Length: 64\r\n", "Transfer-Encoding: chunked\r\n"} {
			for _, dataEOF := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/data-EOF=%v", responseCase.name, strings.TrimSpace(framing), dataEOF), func(t *testing.T) {
					listener := streamTransportListener(t)
					var dial func(context.Context, string, string) (net.Conn, error)
					if dataEOF {
						dial = func(ctx context.Context, network, address string) (net.Conn, error) {
							var dialer net.Dialer
							conn, err := dialer.DialContext(ctx, network, address)
							if err != nil {
								return nil, err
							}
							return &streamTransportFinalRead{Conn: conn, remaining: len(responseCase.wire)}, nil
						}
					}
					var firstBytes atomic.Int32
					trace := &httptrace.ClientTrace{GotFirstResponseByte: func() { firstBytes.Add(1) }}
					server, reads, done, failures := streamTransportProxy(t, "http://"+listener.Addr().String(), dial, trace)
					originDone := streamTransportOrigin(listener, reads, responseCase.wire)
					_, reader := streamTransportHeldRequest(t, server, framing)
					response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
					if err != nil {
						t.Fatal("valid early response was lost to upload termination", err)
					}
					defer response.Body.Close()
					body, err := io.ReadAll(response.Body)
					if err != nil || response.StatusCode != responseCase.status || string(body) != responseCase.body || !response.Close {
						t.Fatalf("early response: status=%d body=%q close=%v error=%v", response.StatusCode, body, response.Close, err)
					}
					streamTransportWait(t, done, "valid response completion retained original held input")
					streamTransportOriginDone(t, originDone)
					if firstBytes.Load() != 1 {
						t.Fatalf("caller first-response-byte trace count = %d", firstBytes.Load())
					}
					select {
					case failure := <-failures:
						t.Fatalf("valid early response became a transport error: %+v", failure)
					default:
					}
				})
			}
		}
	}
}

func TestStreamTransportHTTP1CompletedUploadRetainsConnectionReuseAndCallerTrace(t *testing.T) {
	originErrors := make(chan error, 2)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "complete upload" {
			originErrors <- fmt.Errorf("complete origin upload = %q, %v", body, err)
		}
		w.Header().Set("Content-Length", "7")
		_, _ = io.WriteString(w, "stored\n")
	}))
	defer origin.Close()
	connections := make(chan httptrace.GotConnInfo, 2)
	var firstBytes atomic.Int32
	trace := &httptrace.ClientTrace{
		GotConn:              func(info httptrace.GotConnInfo) { connections <- info },
		GotFirstResponseByte: func() { firstBytes.Add(1) },
	}
	server, _, done, failures := streamTransportProxy(t, origin.URL, nil, trace)
	clientTransport := &http.Transport{}
	defer clientTransport.CloseIdleConnections()
	client := &http.Client{Transport: clientTransport, Timeout: 5 * time.Second}
	for range 2 {
		response, err := client.Post(server.URL+"/files", "application/octet-stream", strings.NewReader("complete upload"))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || string(body) != "stored\n" || response.Close {
			t.Fatalf("complete response = %q, close=%v, error=%v", body, response.Close, err)
		}
		streamTransportWait(t, done, "completed upload retained its handler")
	}
	first, second := streamTransportGotConn(t, connections), streamTransportGotConn(t, connections)
	if first.Conn == nil || second.Conn != first.Conn || !second.Reused || !second.WasIdle {
		t.Fatal("completed upload did not preserve the actual upstream HTTP/1 connection")
	}
	if firstBytes.Load() != 2 {
		t.Fatalf("composed caller first-response-byte trace count = %d", firstBytes.Load())
	}
	select {
	case err := <-originErrors:
		t.Fatal(err)
	default:
	}
	select {
	case failure := <-failures:
		t.Fatalf("complete upload failed: %+v", failure)
	default:
	}
}

func streamTransportSocket(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	listener := streamTransportListener(t)
	accepted := make(chan net.Conn, 1)
	acceptErrors := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			acceptErrors <- err
			return
		}
		accepted <- conn
	}()
	conn, err := StreamDialContext(nil)(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	select {
	case peer := <-accepted:
		t.Cleanup(func() { _ = peer.Close() })
		return conn, peer
	case err := <-acceptErrors:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("owned socket was not accepted")
	}
	return nil, nil
}

type streamTransportHeldClose struct {
	net.Conn
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *streamTransportHeldClose) Close() error {
	c.once.Do(func() { close(c.entered) })
	<-c.release
	return c.Conn.Close()
}

func TestStreamTransportPublishesBeforeBlockingUnderlyingClose(t *testing.T) {
	conn, _ := streamTransportSocket(t)
	owned := conn.(*streamTransportConn)
	held := &streamTransportHeldClose{Conn: owned.Conn, entered: make(chan struct{}), release: make(chan struct{})}
	owned.Conn = held
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(held.release) }) }
	t.Cleanup(release)
	notified := make(chan struct{}, 1)
	ctx, finish := bindStreamConnection(context.Background(), func() { notified <- struct{}{} })
	defer finish()
	httptrace.ContextClientTrace(ctx).GotConn(httptrace.GotConnInfo{Conn: conn})
	closed := make(chan struct{})
	go func() { _ = conn.Close(); close(closed) }()
	streamTransportWait(t, held.entered, "underlying Close was not entered")
	streamTransportWait(t, notified, "owned terminal was hidden behind underlying Close")
	select {
	case <-closed:
		t.Fatal("fixture did not hold underlying Close")
	default:
	}
	release()
	streamTransportWait(t, closed, "released socket Close did not return")
	if ctx.Err() != nil {
		t.Fatal("physical Close canceled the request context")
	}
}

func TestStreamTransportBindingScopesAttemptsAndCleanup(t *testing.T) {
	t.Run("stale-other-connection", func(t *testing.T) {
		old, _ := streamTransportSocket(t)
		current, _ := streamTransportSocket(t)
		notified := make(chan struct{}, 2)
		ctx, finish := bindStreamConnection(context.Background(), func() { notified <- struct{}{} })
		defer finish()
		trace := httptrace.ContextClientTrace(ctx)
		trace.GotConn(httptrace.GotConnInfo{Conn: old})
		trace.GotConn(httptrace.GotConnInfo{Conn: current})
		_ = old.Close()
		select {
		case <-notified:
			t.Fatal("old attempt stopped the newer connection's input")
		case <-time.After(50 * time.Millisecond):
		}
		_ = current.Close()
		streamTransportWait(t, notified, "current attempt did not observe its physical Close")
		finish()
		select {
		case <-notified:
			t.Fatal("binding notified more than once for its current attempt")
		default:
		}
	})
	t.Run("same-pointer-new-attempt", func(t *testing.T) {
		conn, _ := streamTransportSocket(t)
		notified := make(chan struct{}, 1)
		ctx, finish := bindStreamConnection(context.Background(), func() { notified <- struct{}{} })
		defer finish()
		trace := httptrace.ContextClientTrace(ctx)
		trace.GotConn(httptrace.GotConnInfo{Conn: conn})
		trace.GotFirstResponseByte()
		trace.GotConn(httptrace.GotConnInfo{Conn: conn, Reused: true})
		_ = conn.Close()
		streamTransportWait(t, notified, "old attempt's response-byte state leaked into reused pointer")
	})
	t.Run("already-terminal", func(t *testing.T) {
		conn, _ := streamTransportSocket(t)
		_ = conn.Close()
		notified := make(chan struct{}, 1)
		ctx, finish := bindStreamConnection(context.Background(), func() { notified <- struct{}{} })
		defer finish()
		httptrace.ContextClientTrace(ctx).GotConn(httptrace.GotConnInfo{Conn: conn})
		streamTransportWait(t, notified, "subscription missed already-terminal physical connection")
	})
	t.Run("finished-request", func(t *testing.T) {
		conn, _ := streamTransportSocket(t)
		notified := make(chan struct{}, 1)
		ctx, finish := bindStreamConnection(context.Background(), func() { notified <- struct{}{} })
		trace := httptrace.ContextClientTrace(ctx)
		trace.GotConn(httptrace.GotConnInfo{Conn: conn})
		finish()
		_ = conn.Close()
		trace.GotConn(httptrace.GotConnInfo{Conn: conn, Reused: true})
		select {
		case <-notified:
			t.Fatal("completed request retained a terminal subscription")
		case <-time.After(50 * time.Millisecond):
		}
	})
	t.Run("first-byte-is-not-final-headers", func(t *testing.T) {
		conn, _ := streamTransportSocket(t)
		notified := make(chan struct{}, 1)
		ctx, finish := bindStreamConnection(context.Background(), func() { notified <- struct{}{} })
		defer finish()
		trace := httptrace.ContextClientTrace(ctx)
		trace.GotConn(httptrace.GotConnInfo{Conn: conn})
		trace.GotFirstResponseByte()
		_ = conn.Close()
		select {
		case <-notified:
			t.Fatal("first-byte suppression required complete/final response headers")
		case <-time.After(50 * time.Millisecond):
		}
	})
}

func TestStreamTransportPreservesReadDeadlineAndUnderlyingErrors(t *testing.T) {
	conn, peer := streamTransportSocket(t)
	if err := conn.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err := conn.Read(make([]byte, 1))
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("underlying read deadline = %v", err)
	}
	notified := make(chan struct{}, 1)
	ctx, finish := bindStreamConnection(context.Background(), func() { notified <- struct{}{} })
	defer finish()
	trace := httptrace.ContextClientTrace(ctx)
	trace.GotConn(httptrace.GotConnInfo{Conn: conn})
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	writeDone := make(chan error, 1)
	go func() { _, err := peer.Write([]byte("x")); writeDone <- err }()
	var data [1]byte
	if _, err := io.ReadFull(conn, data[:]); err != nil || data[0] != 'x' {
		t.Fatalf("connection after clearing read deadline = %q, %v", data, err)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	select {
	case <-notified:
		t.Fatal("a read deadline was treated as physical terminal")
	case <-time.After(50 * time.Millisecond):
	}
	finish()
	if ctx.Err() != nil {
		t.Fatal("deadline observation canceled request context")
	}
	want := errors.New("dial rejected")
	_, err = StreamDialContext(func(context.Context, string, string) (net.Conn, error) { return nil, want })(context.Background(), "tcp", "unused")
	if err != want {
		t.Fatalf("dial error identity changed: %v", err)
	}
}

func streamTransportHTTP2(t *testing.T, handler http.Handler) (*httptest.Server, *http.Client) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = StreamDialContext(transport.DialContext)
	transport.ForceAttemptHTTP2 = true
	t.Cleanup(transport.CloseIdleConnections)
	t.Cleanup(server.CloseClientConnections)
	return server, &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

type streamTransportResult struct {
	response *http.Response
	err      error
}

func streamTransportResultWait(t *testing.T, results <-chan streamTransportResult) streamTransportResult {
	t.Helper()
	select {
	case result := <-results:
		return result
	case <-time.After(5 * time.Second):
		t.Fatal("HTTP request did not return")
		return streamTransportResult{}
	}
}

func streamTransportGotConn(t *testing.T, connections <-chan httptrace.GotConnInfo) httptrace.GotConnInfo {
	t.Helper()
	select {
	case info := <-connections:
		return info
	case <-time.After(5 * time.Second):
		t.Fatal("caller GotConn trace did not run")
		return httptrace.GotConnInfo{}
	}
}

func streamTransportConnInfo(t *testing.T, connections <-chan httptrace.GotConnInfo) httptrace.GotConnInfo {
	t.Helper()
	info := streamTransportGotConn(t, connections)
	conn, ok := info.Conn.(*tls.Conn)
	if !ok || conn.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatal("owned raw dial wrapper replaced native TLS or lost HTTP/2 ALPN")
	}
	return info
}

func TestStreamTransportTLSHTTP2StreamCancellationPreservesSameConnectionSibling(t *testing.T) {
	firstEntered := make(chan struct{})
	firstDone := make(chan struct{})
	siblingEntered := make(chan struct{})
	releaseSibling := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseSibling) }) }
	server, client := streamTransportHTTP2(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Error("origin did not receive HTTP/2")
		}
		if r.URL.Path == "/cancel" {
			defer close(firstDone)
			close(firstEntered)
			<-r.Context().Done()
			return
		}
		close(siblingEntered)
		select {
		case <-releaseSibling:
			w.Header().Set("Content-Length", "8")
			_, _ = io.WriteString(w, "sibling\n")
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(release)
	var firstTerminal, siblingTerminal atomic.Int32
	firstConnections := make(chan httptrace.GotConnInfo, 1)
	firstContext, cancel := context.WithCancel(context.Background())
	defer cancel()
	firstContext = httptrace.WithClientTrace(firstContext, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { firstConnections <- info },
	})
	firstContext, finishFirst := bindStreamConnection(firstContext, func() { firstTerminal.Add(1) })
	defer finishFirst()
	firstRequest, err := http.NewRequestWithContext(firstContext, http.MethodGet, server.URL+"/cancel", nil)
	if err != nil {
		t.Fatal(err)
	}
	firstResults := make(chan streamTransportResult, 1)
	go func() {
		response, err := client.Do(firstRequest)
		firstResults <- streamTransportResult{response: response, err: err}
	}()
	streamTransportWait(t, firstEntered, "first HTTP/2 request did not enter the origin")
	firstConn := streamTransportConnInfo(t, firstConnections)

	siblingConnections := make(chan httptrace.GotConnInfo, 1)
	siblingContext := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { siblingConnections <- info },
	})
	siblingContext, finishSibling := bindStreamConnection(siblingContext, func() { siblingTerminal.Add(1) })
	defer finishSibling()
	siblingRequest, err := http.NewRequestWithContext(siblingContext, http.MethodGet, server.URL+"/sibling", nil)
	if err != nil {
		t.Fatal(err)
	}
	siblingResults := make(chan streamTransportResult, 1)
	go func() {
		response, err := client.Do(siblingRequest)
		siblingResults <- streamTransportResult{response: response, err: err}
	}()
	streamTransportWait(t, siblingEntered, "sibling HTTP/2 request did not enter the origin")
	siblingConn := streamTransportConnInfo(t, siblingConnections)
	if siblingConn.Conn != firstConn.Conn {
		t.Fatal("sibling did not share the first request's physical HTTP/2 connection")
	}
	cancel()
	first := streamTransportResultWait(t, firstResults)
	if first.response != nil {
		_ = first.response.Body.Close()
	}
	if !errors.Is(first.err, context.Canceled) {
		t.Fatalf("individual HTTP/2 cancellation = %v", first.err)
	}
	streamTransportWait(t, firstDone, "canceled HTTP/2 handler did not retire")
	finishFirst()
	release()
	sibling := streamTransportResultWait(t, siblingResults)
	if sibling.err != nil {
		t.Fatal("individual stream cancellation damaged the same-connection sibling", sibling.err)
	}
	defer sibling.response.Body.Close()
	body, err := io.ReadAll(sibling.response.Body)
	if err != nil || string(body) != "sibling\n" || sibling.response.ProtoMajor != 2 {
		t.Fatalf("HTTP/2 sibling response = %q, protocol=%s, error=%v", body, sibling.response.Proto, err)
	}
	finishSibling()
	if firstTerminal.Load() != 0 || siblingTerminal.Load() != 0 {
		t.Fatalf("stream cancellation was mistaken for physical terminal: first=%d sibling=%d", firstTerminal.Load(), siblingTerminal.Load())
	}
}

func TestStreamTransportTLSHTTP2PhysicalCloseNotifiesAllPreResponseStreams(t *testing.T) {
	entered := make(chan struct{}, 2)
	server, client := streamTransportHTTP2(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Error("origin did not receive HTTP/2")
		}
		entered <- struct{}{}
		<-r.Context().Done()
	}))
	connections := make(chan httptrace.GotConnInfo, 2)
	results := make(chan streamTransportResult, 2)
	contexts := make([]context.Context, 0, 2)
	notifications := make([]chan struct{}, 0, 2)
	for range 2 {
		notified := make(chan struct{}, 1)
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { connections <- info },
		})
		ctx, finish := bindStreamConnection(ctx, func() { notified <- struct{}{} })
		defer finish()
		contexts = append(contexts, ctx)
		notifications = append(notifications, notified)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/held", nil)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			response, err := client.Do(request)
			results <- streamTransportResult{response: response, err: err}
		}()
		// Establish the first native H2 connection before starting its sibling,
		// rather than relying on concurrent dial coalescing.
		streamTransportWait(t, entered, "pre-response HTTP/2 stream did not enter the origin")
	}
	firstConn := streamTransportConnInfo(t, connections)
	secondConn := streamTransportConnInfo(t, connections)
	if firstConn.Conn != secondConn.Conn {
		t.Fatal("physical-close fixture did not use one shared TLS/H2 connection")
	}
	server.CloseClientConnections()
	for i, notified := range notifications {
		streamTransportWait(t, notified, "native TLS unwrapping lost physical terminal notification")
		if contexts[i].Err() != nil {
			t.Fatal("physical connection notification canceled the request context")
		}
		result := streamTransportResultWait(t, results)
		if result.response != nil {
			_ = result.response.Body.Close()
		}
		if result.err == nil {
			t.Fatal("closed pre-response HTTP/2 connection produced a response")
		}
	}
}
