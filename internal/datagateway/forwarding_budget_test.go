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
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// This is the production public Handler with real HTTP sockets and an origin
// observer. It is not a pair of actual agent gateways or native runtime proof.
type forwardingOrigin struct {
	target    url.URL
	transport http.RoundTripper
}

func (o forwardingOrigin) DataTarget(context.Context, string, string, int) (url.URL, http.RoundTripper, error) {
	return o.target, o.transport, nil
}

func refusalGateway(t *testing.T, status int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	calls := &atomic.Int32{}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if status == 503 {
			w.Header().Set("Retry-After", "1")
			// The observer produces an early response without waiting for its
			// own withheld input. The public handler must independently close
			// the original client input, not this backend request body.
			response := &http.Response{StatusCode: status, Header: make(http.Header), Body: http.NoBody}
			if guestproxy.PrepareServiceUnavailableResponse(w, r, response) {
				defer guestproxy.CloseServiceUnavailableRequest(w, r)
			}
		} else {
			_, _ = io.Copy(io.Discard, r.Body)
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Origin", "guest-response")
		w.WriteHeader(status)
		io.WriteString(w, "origin result\n")
	}))
	t.Cleanup(origin.Close)
	target, err := url.Parse(origin.URL)
	must(t, err)
	transport := &http.Transport{Proxy: nil}
	t.Cleanup(transport.CloseIdleConnections)
	handler := NewHandler(func(string) (DataTarget, error) { return forwardingOrigin{target: *target, transport: transport}, nil })
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server, calls
}

func TestPublicHandlerPreserves503AndClosesWithheldHTTP1Upload(t *testing.T) {
	for _, framing := range []string{"Content-Length: 64\r\n", "Transfer-Encoding: chunked\r\n"} {
		t.Run(strings.TrimSpace(framing), func(t *testing.T) {
			server, calls := refusalGateway(t, 503)
			conn, err := net.Dial("tcp", server.Listener.Addr().String())
			must(t, err)
			defer conn.Close()
			must(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
			_, err = fmt.Fprintf(conn, "POST /files HTTP/1.1\r\nHost: test\r\n%sE2b-Sandbox-Id: sandbox\r\nE2b-Sandbox-Port: 49983\r\nX-Access-Token: %s\r\n\r\n", framing, strings.Repeat("t", 48))
			must(t, err)
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
			must(t, err)
			body, err := io.ReadAll(response.Body)
			must(t, err)
			response.Body.Close()
			if response.StatusCode != 503 || response.Header.Get("Retry-After") != "1" || string(body) != "origin result\n" || response.Header.Get("X-Origin") != "guest-response" || response.Header.Get("Cache-Control") != "no-store" || !response.Close || calls.Load() != 1 {
				t.Fatal("public handler changed 503 or waited for withheld upload")
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatal("public refused input did not terminate", err)
			}
			if calls.Load() != 1 {
				t.Fatal("cleanup replayed the origin request")
			}
		})
	}
}

func TestPublicHandlerNon503ResponseUnchanged(t *testing.T) {
	server, calls := refusalGateway(t, 409)
	request, err := http.NewRequest(http.MethodPost, server.URL+"/files", strings.NewReader("complete upload"))
	must(t, err)
	request.Header.Set("E2b-Sandbox-Id", "sandbox")
	request.Header.Set("E2b-Sandbox-Port", "49983")
	request.Header.Set("X-Access-Token", strings.Repeat("t", 48))
	response, err := server.Client().Do(request)
	must(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	must(t, err)
	if response.StatusCode != 409 || response.Close || string(body) != "origin result\n" || calls.Load() != 1 {
		t.Fatal("non-503 response or keepalive changed")
	}
}

func TestPublicHandlerTransportErrorStill502(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	origin.Close()
	target, err := url.Parse(origin.URL)
	must(t, err)
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	server := httptest.NewServer(NewHandler(func(string) (DataTarget, error) { return forwardingOrigin{target: *target, transport: transport}, nil }))
	defer server.Close()
	request := dataRequest(t, context.Background(), http.MethodGet, server.URL+"/files", "sandbox")
	response, err := server.Client().Do(request)
	must(t, err)
	defer response.Body.Close()
	if response.StatusCode != 502 {
		t.Fatal("transport failure status changed")
	}
}

func TestPublicHandlerGuest503DelayedBodySurvivesWithheldUpload(t *testing.T) {
	for _, framing := range []string{"Content-Length: 64\r\n", "Transfer-Encoding: chunked\r\n"} {
		t.Run(strings.TrimSpace(framing), func(t *testing.T) {
			const final = "complete delayed origin 503 body\n"
			releaseBody := make(chan struct{}, 1)
			var calls atomic.Int32
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				conn, buffer, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				_, err = fmt.Fprintf(buffer, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: %d\r\nX-Origin: delayed-guest-response\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", len(final))
				if err != nil {
					return
				}
				if err := buffer.Flush(); err != nil {
					return
				}
				<-releaseBody
				_, _ = io.WriteString(conn, final)
			}))
			defer origin.Close()
			defer close(releaseBody)
			target, err := url.Parse(origin.URL)
			must(t, err)
			transport := &http.Transport{Proxy: nil}
			defer transport.CloseIdleConnections()
			server := httptest.NewServer(NewHandler(func(string) (DataTarget, error) {
				return forwardingOrigin{target: *target, transport: transport}, nil
			}))
			defer server.Close()
			conn, err := net.Dial("tcp", server.Listener.Addr().String())
			must(t, err)
			defer conn.Close()
			must(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
			_, err = fmt.Fprintf(conn, "POST /files HTTP/1.1\r\nHost: test\r\n%sE2b-Sandbox-Id: sandbox\r\nE2b-Sandbox-Port: 49983\r\nX-Access-Token: %s\r\n\r\n", framing, strings.Repeat("t", 48))
			must(t, err)
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
			must(t, err)
			defer response.Body.Close()
			if response.StatusCode != 503 || response.Header.Get("X-Origin") != "delayed-guest-response" || response.Header.Get("Retry-After") != "" {
				t.Fatal("public handler reclassified real early guest 503")
			}
			releaseBody <- struct{}{}
			body, err := io.ReadAll(response.Body)
			if err != nil || string(body) != final {
				t.Fatalf("public handler truncated delayed 503 body: body=%q error=%v", body, err)
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatal("public completed 503 did not terminate withheld input", err)
			}
			if calls.Load() != 1 {
				t.Fatal("public 503 cleanup replayed origin work")
			}
		})
	}
}
