package datagateway

import (
	"bufio"
	"context"
	"fmt"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func waitStreamHandler(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("public stream handler did not finish")
	}
}

// Real origin sockets preserve the uncertainty of an application response. The
// observer is not execution authorization and does not qualify a native runtime.
func TestPublicHandlerDelayedNon503WithheldHTTP1UploadAndFraming(t *testing.T) {
	for _, uploadFraming := range []string{"Content-Length: 64\r\n", "Transfer-Encoding: chunked\r\n"} {
		for _, chunkedResponse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/chunked-response=%v", strings.TrimSpace(uploadFraming), chunkedResponse), func(t *testing.T) {
				const final = "complete uncertain application outcome\n"
				release := make(chan struct{})
				var releaseOnce sync.Once
				var calls atomic.Int32
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					conn, buffer, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					_, _ = io.WriteString(buffer, "HTTP/1.1 409 Conflict\r\nX-Origin: delayed-application-result\r\nConnection: close\r\n")
					if chunkedResponse {
						_, _ = io.WriteString(buffer, "Transfer-Encoding: chunked\r\n\r\n")
					} else {
						_, _ = fmt.Fprintf(buffer, "Content-Length: %d\r\n\r\n", len(final))
					}
					if err := buffer.Flush(); err != nil {
						return
					}
					<-release
					if chunkedResponse {
						_, _ = fmt.Fprintf(conn, "%x\r\n%s\r\n0\r\n\r\n", len(final), final)
					} else {
						_, _ = io.WriteString(conn, final)
					}
				}))
				defer origin.Close()
				target, err := url.Parse(origin.URL)
				must(t, err)
				transport := &http.Transport{Proxy: nil}
				defer transport.CloseIdleConnections()
				handlerDone := make(chan struct{})
				handler := NewHandler(func(string) (DataTarget, error) { return forwardingOrigin{target: *target, transport: transport}, nil })
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					defer close(handlerDone)
					handler.ServeHTTP(w, r)
				}))
				defer server.Close()
				defer releaseOnce.Do(func() { close(release) })
				conn, err := net.Dial("tcp", server.Listener.Addr().String())
				must(t, err)
				defer conn.Close()
				must(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
				_, err = fmt.Fprintf(conn, "POST /files HTTP/1.1\r\nHost: test\r\n%sE2b-Sandbox-Id: sandbox\r\nE2b-Sandbox-Port: 49983\r\nX-Access-Token: %s\r\n\r\n", uploadFraming, strings.Repeat("t", 48))
				must(t, err)
				reader := bufio.NewReader(conn)
				response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
				must(t, err)
				defer response.Body.Close()
				if response.StatusCode != 409 || response.Header.Get("X-Origin") != "delayed-application-result" {
					t.Fatal("public handler replaced a real application response")
				}
				releaseOnce.Do(func() { close(release) })
				body, err := io.ReadAll(response.Body)
				if err != nil || string(body) != final {
					t.Fatalf("normal input settlement truncated valid delayed response/framing: body=%q error=%v", body, err)
				}
				if _, err := reader.ReadByte(); err != io.EOF {
					t.Fatal("withheld HTTP/1 input was reused or retained", err)
				}
				waitStreamHandler(t, handlerDone)
				if calls.Load() != 1 {
					t.Fatal("normal response settlement replayed application work")
				}
			})
		}
	}
}

func TestPublicHandlerHTTP2DelayedResponseSettlesOnlyOriginalInput(t *testing.T) {
	for _, hop := range []struct{ status, protocol int }{{503, 1}, {409, 1}, {503, 2}, {409, 2}} {
		status, protocol := hop.status, hop.protocol
		t.Run(fmt.Sprintf("%d/upstream-h%d", status, protocol), func(t *testing.T) {
			release := make(chan struct{})
			var releaseOnce sync.Once
			origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != protocol {
					t.Errorf("origin hop negotiated HTTP/%d, want HTTP/%d", r.ProtoMajor, protocol)
					w.WriteHeader(500)
					return
				}
				bound, finish := guestproxy.BindStreamIO(w, r)
				defer finish()
				guestproxy.PrepareStreamResponse(bound.Context(), w, nil)
				w.Header().Set("X-Origin", "delayed-application-response")
				w.WriteHeader(status)
				if r.Method == http.MethodPost {
					_, _ = io.WriteString(w, "origin-prefix\n")
					_ = http.NewResponseController(w).Flush()
					<-release
				}
				_, _ = io.WriteString(w, "complete origin response\n")
			}))
			if protocol == 2 {
				origin.EnableHTTP2 = true
				origin.StartTLS()
			} else {
				origin.Start()
			}
			defer origin.Close()
			target, err := url.Parse(origin.URL)
			must(t, err)
			// Both outgoing protocols must preserve a delayed response while
			// the incoming HTTP/2 upload and its sibling remain independent.
			transport := &http.Transport{Proxy: nil}
			if protocol == 2 {
				transport = origin.Client().Transport.(*http.Transport)
			}
			defer transport.CloseIdleConnections()
			handler := NewHandler(func(string) (DataTarget, error) { return forwardingOrigin{target: *target, transport: transport}, nil })
			server := httptest.NewUnstartedServer(handler)
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()
			defer releaseOnce.Do(func() { close(release) })
			client := server.Client()
			client.Timeout = 5 * time.Second
			body, upload := io.Pipe()
			defer body.Close()
			defer upload.Close()
			request := dataRequest(t, context.Background(), http.MethodPost, server.URL+"/files", "sandbox")
			request.Body = body
			request.ContentLength = -1
			var firstConn, siblingConn net.Conn
			request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { firstConn = info.Conn }}))
			response, err := client.Do(request)
			must(t, err)
			defer response.Body.Close()
			prefix := make([]byte, len("origin-prefix\n"))
			_, err = io.ReadFull(response.Body, prefix)
			must(t, err)
			if response.ProtoMajor != 2 || response.StatusCode != status || string(prefix) != "origin-prefix\n" {
				t.Fatal("delayed HTTP/2 application response was reclassified")
			}
			// Keep this sibling in the same public connection while the first
			// stream's original upload and application response remain open.
			siblingRequest := dataRequest(t, context.Background(), http.MethodGet, server.URL+"/files", "sandbox")
			siblingRequest = siblingRequest.WithContext(httptrace.WithClientTrace(siblingRequest.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { siblingConn = info.Conn }}))
			sibling, err := client.Do(siblingRequest)
			must(t, err)
			result, err := io.ReadAll(sibling.Body)
			sibling.Body.Close()
			if err != nil || sibling.ProtoMajor != 2 || firstConn == nil || siblingConn != firstConn || string(result) != "complete origin response\n" {
				t.Fatalf("original input settlement damaged HTTP/2 connection sibling: body=%q error=%v", result, err)
			}
			releaseOnce.Do(func() { close(release) })
			result, err = io.ReadAll(response.Body)
			if err != nil || string(result) != "complete origin response\n" {
				t.Fatalf("ordinary body close truncated delayed HTTP/2 application response: tail=%q error=%v", result, err)
			}
		})
	}
}

type observingStreamTransport struct {
	transport http.RoundTripper
	contexts  chan<- context.Context
}

func (t observingStreamTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.contexts <- r.Context()
	return t.transport.RoundTrip(r)
}

func TestPublicHandlerScopedRevocationAfterHeadersAddsNoErrorFrame(t *testing.T) {
	originDone := make(chan struct{})
	var calls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(originDone)
		calls.Add(1)
		_, _ = io.WriteString(w, "application-prefix\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer origin.Close()
	target, err := url.Parse(origin.URL)
	must(t, err)
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	contexts := make(chan context.Context, 1)
	observing := observingStreamTransport{transport: transport, contexts: contexts}
	handlerDone := make(chan struct{})
	handler := NewHandler(func(string) (DataTarget, error) { return forwardingOrigin{target: *target, transport: observing}, nil })
	handler.metrics = &GatewayMetrics{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	request := dataRequest(t, context.Background(), http.MethodGet, server.URL+"/files", "sandbox")
	response, err := server.Client().Do(request)
	must(t, err)
	defer response.Body.Close()
	prefix := make([]byte, len("application-prefix\n"))
	_, err = io.ReadFull(response.Body, prefix)
	must(t, err)
	var ctx context.Context
	select {
	case ctx = <-contexts:
	case <-time.After(5 * time.Second):
		t.Fatal("proxy rewrite lost the direct scoped revocation context")
	}
	guestproxy.RevokeStreamIO(ctx)
	tail, err := io.ReadAll(response.Body)
	if response.StatusCode != 200 || string(prefix) != "application-prefix\n" || len(tail) != 0 || err == nil {
		t.Fatalf("scoped revocation replaced or extended committed application output: tail=%q error=%v", tail, err)
	}
	waitStreamHandler(t, handlerDone)
	waitStreamHandler(t, originDone)
	if calls.Load() != 1 {
		t.Fatal("revocation retargeted or replayed application work")
	}
	body := gatewayMetricsText(t, handler.metrics)
	requireGatewaySample(t, body, `cellglen_gateway_http_requests_total{method="GET",status_class="2xx"}`, "1")
	requireGatewaySample(t, body, `cellglen_gateway_upstream_forward_errors_total{transport="http"}`, "0")
}

func TestPublicHandlerTransportFailureWithHeldUploadPreservesUnknownOutcome(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	}))
	defer origin.Close()
	target, err := url.Parse(origin.URL)
	must(t, err)
	transport := &http.Transport{Proxy: nil}
	transport.DialContext = guestproxy.StreamDialContext(transport.DialContext)
	defer transport.CloseIdleConnections()
	handler := NewHandler(func(string) (DataTarget, error) { return forwardingOrigin{target: *target, transport: transport}, nil })
	server := httptest.NewServer(handler)
	defer server.Close()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	must(t, err)
	defer conn.Close()
	must(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = fmt.Fprintf(conn, "POST /files HTTP/1.1\r\nHost: test\r\nContent-Length: 64\r\nE2b-Sandbox-Id: sandbox\r\nE2b-Sandbox-Port: 49983\r\nX-Access-Token: %s\r\n\r\n", strings.Repeat("t", 48))
	must(t, err)
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
	must(t, err)
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 502 || !strings.Contains(string(body), "outcome unknown") {
		t.Fatalf("transport unwind lost uncertainty or final response framing: status=%d body=%q error=%v", response.StatusCode, body, err)
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatal("transport failure retained its withheld original input", err)
	}
}
